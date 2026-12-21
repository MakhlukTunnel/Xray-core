//! Unary and server-streaming API transport using HTTP/2 and the Xray protobuf contract.
use crate::app::proxyman::command::HandlerService;
use crate::app::router::Router;
use crate::app::router::command::command::RoutingService;
use crate::app::stats::command::StatsService;
use crate::common::errors::{Error, Result};
use bytes::{BufMut, Bytes, BytesMut};
use prost::Message;
use std::{net::SocketAddr, sync::Arc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const XRAY: &str = "/xray.app.proxyman.command.HandlerService/";
const V2RAY: &str = "/v2ray.core.app.proxyman.command.HandlerService/";
const STATS_XRAY: &str = "/xray.app.stats.command.StatsService/";
const STATS_V2RAY: &str = "/v2ray.core.app.stats.command.StatsService/";
const ROUTING_XRAY: &str = "/xray.app.router.command.RoutingService/";
const ROUTING_V2RAY: &str = "/v2ray.core.app.router.command.RoutingService/";
const OBSERVATORY_XRAY: &str = "/xray.core.app.observatory.command.ObservatoryService/";
const OBSERVATORY_V2RAY: &str = "/v2ray.core.app.observatory.command.ObservatoryService/";
const LOGGER_XRAY: &str = "/xray.app.log.command.LoggerService/";
const LOGGER_V2RAY: &str = "/v2ray.core.app.log.command.LoggerService/";
const REFLECTION_V1: &str = "/grpc.reflection.v1.ServerReflection/";
const REFLECTION_V1ALPHA: &str = "/grpc.reflection.v1alpha.ServerReflection/";

/// Enabled Commander services, mirroring the Go service registry:
/// a service that is not enabled answers unknown-service.
#[derive(Clone, Default)]
pub struct ApiServices {
    pub handler: Option<Arc<HandlerService>>,
    pub routing: Option<Arc<RoutingService>>,
    pub stats: Option<Arc<StatsService>>,
    pub observatory:
        Option<Arc<crate::app::observatory::command::command::ObservatoryCommandServer>>,
    pub logger: bool,
    pub reflection: bool,
}

impl ApiServices {
    pub fn service_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        if self.handler.is_some() {
            names.push("xray.app.proxyman.command.HandlerService".into());
            names.push("v2ray.core.app.proxyman.command.HandlerService".into());
        }
        if self.stats.is_some() {
            names.push("xray.app.stats.command.StatsService".into());
            names.push("v2ray.core.app.stats.command.StatsService".into());
        }
        if self.routing.is_some() {
            names.push("xray.app.router.command.RoutingService".into());
            names.push("v2ray.core.app.router.command.RoutingService".into());
        }
        if self.observatory.is_some() {
            names.push("xray.core.app.observatory.command.ObservatoryService".into());
            names.push("v2ray.core.app.observatory.command.ObservatoryService".into());
        }
        if self.logger {
            names.push("xray.app.log.command.LoggerService".into());
            names.push("v2ray.core.app.log.command.LoggerService".into());
        }
        names
    }
}

fn unknown_service(path: &str) -> Status {
    let service = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default();
    Status::new(12, format!("unknown service {service}"))
}

fn unknown_method(path: &str, method: &str) -> Status {
    let service = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default();
    Status::new(12, format!("unknown method {method} for service {service}"))
}

/// Serve one gRPC connection (TCP, Unix, or routed outbound duplex).
pub async fn serve_stream<S>(stream: S, services: ApiServices, stop: CancellationToken)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let handshake = tokio::select! {
        _ = stop.cancelled() => return,
        result = h2::server::handshake(stream) => result,
    };
    let Ok(mut connection) = handshake else {
        return;
    };
    loop {
        let request = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            request = connection.accept() => request,
        };
        let Some(Ok((request, respond))) = request else {
            break;
        };
        let services = services.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {},
                _ = serve(request, respond, services) => {},
            }
        });
    }
}

#[derive(Clone)]
pub(crate) struct ApiShutdown {
    token: CancellationToken,
    listener: Arc<std::sync::Mutex<Option<tokio::net::TcpListener>>>,
}

impl ApiShutdown {
    pub(crate) fn cancel(&self) {
        // Instance::close is synchronous and can run on the accept task's
        // own thread. Release the socket before returning to the caller.
        self.listener.lock().unwrap().take();
        self.token.cancel();
    }
}

pub struct HandlerApi {
    address: SocketAddr,
    shutdown: ApiShutdown,
    task: Option<JoinHandle<()>>,
}

impl HandlerApi {
    pub async fn bind(address: SocketAddr, service: Arc<HandlerService>) -> Result<Self> {
        Self::bind_with_router(address, Some(service), None).await
    }

    pub async fn bind_with_router(
        address: SocketAddr,
        service: Option<Arc<HandlerService>>,
        router: Option<Arc<Router>>,
    ) -> Result<Self> {
        Self::bind_with_routing_service(
            address,
            service,
            router.map(|router| Arc::new(RoutingService::new(router))),
        )
        .await
    }

    pub async fn bind_with_routing_service(
        address: SocketAddr,
        service: Option<Arc<HandlerService>>,
        router: Option<Arc<RoutingService>>,
    ) -> Result<Self> {
        Self::bind_with_services(address, service, router, None, None).await
    }

    pub async fn bind_with_services(
        address: SocketAddr,
        service: Option<Arc<HandlerService>>,
        router: Option<Arc<RoutingService>>,
        stats: Option<Arc<StatsService>>,
        observatory: Option<
            Arc<crate::app::observatory::command::command::ObservatoryCommandServer>,
        >,
    ) -> Result<Self> {
        Self::bind_api(
            address,
            ApiServices {
                handler: service,
                routing: router,
                stats,
                observatory,
                logger: false,
                reflection: false,
            },
        )
        .await
    }

    pub async fn bind_api(address: SocketAddr, services: ApiServices) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let listener = Arc::new(std::sync::Mutex::new(Some(listener)));
        let shutdown = ApiShutdown {
            listener: listener.clone(),
            token: CancellationToken::new(),
        };
        let stop = shutdown.token.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    accepted = std::future::poll_fn(|cx| {
                        let guard = listener.lock().unwrap();
                        match guard.as_ref() {
                            Some(socket) => socket.poll_accept(cx).map(Some),
                            None => std::task::Poll::Ready(None),
                        }
                    }) => match accepted { Some(accepted) => accepted, None => break },
                };
                let (stream, _) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        crate::common::errors::log_warning(format!(
                            "Handler API accept failed: {error}"
                        ));
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                tokio::spawn(serve_stream(stream, services.clone(), stop.clone()));
            }
        });
        Ok(Self {
            address,
            shutdown,
            task: Some(task),
        })
    }

    /// Go Commander listen on a Unix socket path ("/path" or "@abstract").
    /// Unix sockets are unix-only here (abstract names Linux/Android only);
    /// other platforms reject the listen explicitly, TCP stays available.
    #[cfg(not(unix))]
    pub async fn bind_unix_api(path: &str, _services: ApiServices) -> Result<Self> {
        Err(Error::Unsupported(format!(
            "unix socket listen {path} is not supported on this platform"
        )))
    }

    #[cfg(unix)]
    pub async fn bind_unix_api(path: &str, services: ApiServices) -> Result<Self> {
        let listener = if let Some(abstract_name) = path.strip_prefix('@') {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                #[cfg(target_os = "android")]
                use std::os::android::net::SocketAddrExt;
                #[cfg(target_os = "linux")]
                use std::os::linux::net::SocketAddrExt;
                use std::os::unix::net::UnixListener as StdUnixListener;
                let address = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name)?;
                let std_listener = StdUnixListener::bind_addr(&address)?;
                std_listener.set_nonblocking(true)?;
                tokio::net::UnixListener::from_std(std_listener)?
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let _ = abstract_name;
                return Err(Error::Unsupported(format!(
                    "abstract unix socket listen {path} is not supported on this platform"
                )));
            }
        } else {
            let _ = std::fs::remove_file(path);
            tokio::net::UnixListener::bind(path)?
        };
        let shutdown = ApiShutdown {
            listener: Arc::new(std::sync::Mutex::new(None)),
            token: CancellationToken::new(),
        };
        let stop = shutdown.token.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    accepted = listener.accept() => accepted,
                };
                let Ok((stream, _)) = accepted else { break };
                tokio::spawn(serve_stream(stream, services.clone(), stop.clone()));
            }
        });
        Ok(Self {
            address: "127.0.0.1:0".parse().unwrap(),
            shutdown,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub(crate) fn shutdown_handle(&self) -> ApiShutdown {
        self.shutdown.clone()
    }
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }
    pub async fn close(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for HandlerApi {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

struct Status {
    code: u8,
    message: String,
}
impl Status {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
impl From<Error> for Status {
    fn from(error: Error) -> Self {
        Self::new(2, error.to_string())
    }
}

fn decompress(
    flag: u8,
    payload: &[u8],
    encoding: Option<&str>,
) -> std::result::Result<Bytes, Status> {
    if flag == 0 {
        return Ok(Bytes::copy_from_slice(payload));
    }
    match encoding {
        Some("gzip") => {
            use std::io::Read;
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(payload)
                .read_to_end(&mut out)
                .map_err(|error| Status::new(13, format!("gzip decompress: {error}")))?;
            if out.len() > MAX_MESSAGE {
                return Err(Status::new(8, "request exceeds 4 MiB"));
            }
            Ok(Bytes::from(out))
        }
        _ => Err(Status::new(
            12,
            format!(
                "grpc: Decompressor is not installed for grpc-encoding \"{}\"",
                encoding.unwrap_or_default()
            ),
        )),
    }
}

async fn read_message(
    mut body: h2::RecvStream,
    encoding: Option<String>,
) -> std::result::Result<Bytes, Status> {
    let mut data = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|error| Status::new(13, error.to_string()))?;
        if data.len() + chunk.len() > MAX_MESSAGE + 5 {
            return Err(Status::new(8, "request exceeds 4 MiB"));
        }
        data.extend_from_slice(&chunk);
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|error| Status::new(13, error.to_string()))?;
        if data.len() >= 5 {
            let length = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
            if length > MAX_MESSAGE {
                return Err(Status::new(8, "request exceeds 4 MiB"));
            }
            if data.len() > length + 5 {
                return Err(Status::new(13, "expected one unary message"));
            }
        }
    }
    if data.len() < 5 {
        return Err(Status::new(13, "missing gRPC message envelope"));
    }
    let length = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
    if data.len() != length + 5 {
        return Err(Status::new(13, "truncated gRPC message"));
    }
    let flag = data[0];
    decompress(flag, &data[5..], encoding.as_deref())
}

fn parse_grpc_timeout(value: &str) -> Option<std::time::Duration> {
    let (number, unit) = value.split_at(value.len().saturating_sub(1));
    let number: u64 = number.parse().ok()?;
    Some(match unit {
        "H" => std::time::Duration::from_secs(number * 3600),
        "M" => std::time::Duration::from_secs(number * 60),
        "S" => std::time::Duration::from_secs(number),
        "m" => std::time::Duration::from_millis(number),
        "u" => std::time::Duration::from_micros(number),
        "n" => std::time::Duration::from_nanos(number),
        _ => return None,
    })
}

fn decode<M: Message + Default>(bytes: &[u8]) -> std::result::Result<M, Status> {
    M::decode(bytes).map_err(|error| Status::new(13, format!("invalid protobuf: {error}")))
}

async fn call(
    path: &str,
    body: Bytes,
    services: &ApiServices,
) -> std::result::Result<Vec<u8>, Status> {
    let service = services.handler.as_deref();
    let routing = services.routing.as_ref();
    let stats = services.stats.as_deref();
    let observatory = services.observatory.as_deref();
    if let Some(method) = path
        .strip_prefix(LOGGER_XRAY)
        .or_else(|| path.strip_prefix(LOGGER_V2RAY))
    {
        if !services.logger {
            return Err(unknown_service(path));
        }
        return match method {
            "RestartLogger" => {
                // Go closes and restarts the log feature; the Rust
                // logger is process-global, so restart is a no-op
                // success with the same response shape.
                Ok(Vec::new())
            }
            _ => Err(unknown_method(path, method)),
        };
    }
    if let Some(method) = path
        .strip_prefix(OBSERVATORY_XRAY)
        .or_else(|| path.strip_prefix(OBSERVATORY_V2RAY))
    {
        let observatory = observatory.ok_or_else(|| unknown_service(path))?;
        return match method {
            "GetOutboundStatus" => {
                let request = decode::<
                    crate::app::observatory::command::command_pb::GetOutboundStatusRequest,
                >(&body)?;
                Ok(
                    <crate::app::observatory::command::command::ObservatoryCommandServer as crate::app::observatory::command::command_grpc_pb::ObservatoryService>::get_outbound_status(
                        observatory,
                        request,
                    )
                    .await?
                    .encode_to_vec(),
                )
            }
            _ => Err(unknown_method(path, method)),
        };
    }
    if let Some(method) = path
        .strip_prefix(STATS_XRAY)
        .or_else(|| path.strip_prefix(STATS_V2RAY))
    {
        let stats = stats.ok_or_else(|| unknown_service(path))?;
        return stats
            .call_rpc(method, &body)
            .map_err(|error| Status::new(error.code, error.message));
    }
    if let Some(method) = path
        .strip_prefix(ROUTING_XRAY)
        .or_else(|| path.strip_prefix(ROUTING_V2RAY))
    {
        let routing = routing.ok_or_else(|| unknown_service(path))?;
        let router = routing.router();
        return match method {
            "TestRoute" => {
                let request =
                    decode::<crate::app::router::command::command_pb::TestRouteRequest>(&body)?;
                Ok(routing.test_route_request(request).await?.encode_to_vec())
            }
            "SubscribeRoutingStats" => {
                decode::<crate::app::router::command::command_pb::SubscribeRoutingStatsRequest>(
                    &body,
                )?;
                Err(Status::new(
                    2,
                    "app/router/command: Routing statistics not enabled.",
                ))
            }
            "GetBalancerInfo" => {
                let request = decode::<
                    crate::app::router::command::command_pb::GetBalancerInfoRequest,
                >(&body)?;
                Ok(RoutingService::new(router.clone())
                    .get_balancer_info(&request.tag)?
                    .encode_to_vec())
            }
            "OverrideBalancerTarget" => {
                use crate::app::router::command::command_pb::{
                    OverrideBalancerTargetRequest, OverrideBalancerTargetResponse,
                };
                let request = decode::<OverrideBalancerTargetRequest>(&body)?;
                router.set_override_target(&request.balancer_tag, &request.target)?;
                Ok(OverrideBalancerTargetResponse {}.encode_to_vec())
            }
            "AddRule" => {
                use crate::app::router::command::command_pb::{AddRuleRequest, AddRuleResponse};
                let request = decode::<AddRuleRequest>(&body)?;
                let config = request
                    .config
                    .ok_or_else(|| Status::new(2, "missing routing config"))?;
                if config.r#type != "xray.app.router.Config" {
                    return Err(Status::new(2, "AddRule: config type error"));
                }
                let config = decode::<crate::app::router::config_pb::Config>(&config.value)?;
                router.reload_rules(config, request.should_append)?;
                Ok(AddRuleResponse {}.encode_to_vec())
            }
            "RemoveRule" => {
                use crate::app::router::command::command_pb::{
                    RemoveRuleRequest, RemoveRuleResponse,
                };
                let request = decode::<RemoveRuleRequest>(&body)?;
                router.remove_rule(&request.rule_tag)?;
                Ok(RemoveRuleResponse {}.encode_to_vec())
            }
            "ListRule" => {
                let _request =
                    decode::<crate::app::router::command::command_pb::ListRuleRequest>(&body)?;
                Ok(RoutingService::new(router.clone())
                    .list_rules()
                    .encode_to_vec())
            }
            _ => Err(unknown_method(path, method)),
        };
    }
    let Some(method) = path.strip_prefix(XRAY).or_else(|| path.strip_prefix(V2RAY)) else {
        return Err(unknown_service(path));
    };
    let service = service.ok_or_else(|| unknown_service(path))?;
    Ok(match method {
        "AddInbound" => service
            .add_inbound_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "AddOutbound" => service
            .add_outbound_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "ListInbounds" => service
            .list_inbounds_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "ListOutbounds" => service
            .list_outbounds_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "RemoveInbound" => service
            .remove_inbound_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "RemoveOutbound" => service
            .remove_outbound_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "AlterInbound" => service
            .alter_inbound_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "AlterOutbound" => service
            .alter_outbound_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "GetInboundUsers" => service
            .get_inbound_users_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        "GetInboundUsersCount" => service
            .get_inbound_users_count_rpc(decode(&body)?)
            .await?
            .encode_to_vec(),
        _ => {
            return Err(unknown_method(path, method));
        }
    })
}

enum ApiPayload {
    Unary(Vec<u8>),
    Reflection(h2::RecvStream, Option<String>, Vec<String>),
    Subscription(
        crate::features::stats::stats::StatsSubscription,
        Vec<String>,
    ),
}

async fn send_grpc_message(
    stream: &mut h2::SendStream<Bytes>,
    body: Vec<u8>,
) -> std::result::Result<(), Status> {
    if body.len() > MAX_MESSAGE {
        return Err(Status::new(8, "response exceeds 4 MiB"));
    }
    let mut frame = BytesMut::with_capacity(body.len() + 5);
    frame.put_u8(0);
    frame.put_u32(body.len() as u32);
    frame.extend_from_slice(&body);
    let mut frame = frame.freeze();
    while !frame.is_empty() {
        stream.reserve_capacity(frame.len());
        let capacity = futures::future::poll_fn(|cx| stream.poll_capacity(cx)).await;
        let Some(Ok(capacity)) = capacity else {
            return Err(Status::new(1, "stream cancelled"));
        };
        if capacity == 0 {
            continue;
        }
        let chunk = frame.split_to(capacity.min(frame.len()));
        stream
            .send_data(chunk, false)
            .map_err(|error| Status::new(1, error.to_string()))?;
    }
    Ok(())
}

fn encode_status_message(message: &str) -> String {
    let mut result = String::new();
    for byte in message.bytes() {
        if (0x20..=0x7e).contains(&byte) && byte != b'%' {
            result.push(byte as char);
        } else {
            result.push_str(&format!("%{byte:02X}"));
        }
    }
    result
}

async fn serve(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    services: ApiServices,
) {
    let path = request.uri().path().to_string();
    let content_type_ok = request
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value == "application/grpc"
                || value.starts_with("application/grpc+")
                || value.starts_with("application/grpc;")
        });
    let encoding = request
        .headers()
        .get("grpc-encoding")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let timeout = request
        .headers()
        .get("grpc-timeout")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_grpc_timeout);
    let is_reflection = [REFLECTION_V1, REFLECTION_V1ALPHA]
        .iter()
        .any(|prefix| path == format!("{prefix}ServerReflectionInfo"));
    let result = if request.method() != http::Method::POST {
        Err(Status::new(12, "gRPC requires POST"))
    } else if !content_type_ok {
        Err(Status::new(13, "expected application/grpc content type"))
    } else if is_reflection {
        if !services.reflection {
            Err(unknown_service(&path))
        } else {
            Ok(ApiPayload::Reflection(
                request.into_body(),
                encoding,
                services.service_names(),
            ))
        }
    } else if [
        XRAY,
        V2RAY,
        ROUTING_XRAY,
        ROUTING_V2RAY,
        STATS_XRAY,
        STATS_V2RAY,
        OBSERVATORY_XRAY,
        OBSERVATORY_V2RAY,
        LOGGER_XRAY,
        LOGGER_V2RAY,
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
    {
        match read_message(request.into_body(), encoding).await {
            Ok(body) => {
                if [ROUTING_XRAY, ROUTING_V2RAY]
                    .iter()
                    .any(|prefix| path == format!("{prefix}SubscribeRoutingStats"))
                {
                    (|| {
                        let routing = services
                            .routing
                            .as_ref()
                            .ok_or_else(|| unknown_service(&path))?;
                        let request = decode::<
                            crate::app::router::command::command_pb::SubscribeRoutingStatsRequest,
                        >(&body)?;
                        Ok(ApiPayload::Subscription(
                            routing.subscribe()?,
                            request.field_selectors,
                        ))
                    })()
                } else {
                    let call = call(&path, body, &services);
                    let outcome = match timeout {
                        Some(limit) => tokio::time::timeout(limit, call)
                            .await
                            .map_err(|_| Status::new(4, "context deadline exceeded")),
                        None => Ok(call.await),
                    };
                    outcome.and_then(|inner| inner).map(ApiPayload::Unary)
                }
            }
            Err(status) => Err(status),
        }
    } else {
        Err(unknown_service(&path))
    };
    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let Ok(mut stream) = respond.send_response(response, false) else {
        return;
    };
    let status = match result {
        Ok(ApiPayload::Unary(body)) => match send_grpc_message(&mut stream, body).await {
            Ok(()) => Status::new(0, ""),
            Err(status) => status,
        },
        Ok(ApiPayload::Reflection(mut body, encoding, names)) => {
            // Bidi streaming: answer each request as it arrives.
            let mut buffer = BytesMut::new();
            let mut status = Status::new(0, "");
            'outer: loop {
                while buffer.len() < 5
                    || buffer.len()
                        < 5 + u32::from_be_bytes(buffer[1..5].try_into().unwrap()) as usize
                {
                    match body.data().await {
                        Some(Ok(chunk)) => {
                            body.flow_control().release_capacity(chunk.len()).ok();
                            buffer.extend_from_slice(&chunk);
                        }
                        Some(Err(error)) => {
                            status = Status::new(13, error.to_string());
                            break 'outer;
                        }
                        None => break 'outer,
                    }
                }
                let length = u32::from_be_bytes(buffer[1..5].try_into().unwrap()) as usize;
                let frame = buffer.split_to(5 + length);
                let message = match decompress(frame[0], &frame[5..], encoding.as_deref()) {
                    Ok(message) => message,
                    Err(error) => {
                        status = error;
                        break;
                    }
                };
                let response = match decode::<super::reflection::ServerReflectionRequest>(&message)
                {
                    Ok(request) => super::reflection::handle(request, &names).encode_to_vec(),
                    Err(error) => {
                        status = error;
                        break;
                    }
                };
                if let Err(error) = send_grpc_message(&mut stream, response).await {
                    status = error;
                    break;
                }
            }
            status
        }
        Ok(ApiPayload::Subscription(mut subscriber, selectors)) => {
            use crate::app::router::command::command::RoutingStatsEvent;
            loop {
                let event = tokio::select! {
                    _ = futures::future::poll_fn(|cx| stream.poll_reset(cx)) => return,
                    event = subscriber.recv() => event,
                };
                let event = match event {
                    Ok(value) => match value.downcast_ref::<RoutingStatsEvent>() {
                        Some(route) => route.clone(),
                        None => {
                            break Status::new(
                                2,
                                "app/router/command: Upstream sent malformed statistics.",
                            );
                        }
                    },
                    Err(_) => {
                        break Status::new(
                            2,
                            "app/router/command: Upstream closed the subscriber channel.",
                        );
                    }
                };
                match event {
                    RoutingStatsEvent::Route(route) => {
                        let projected = crate::app::router::command::config::as_protobuf_message(
                            &route,
                            route.outbound_tag.clone(),
                            None,
                            &selectors,
                        );
                        if let Err(status) =
                            send_grpc_message(&mut stream, projected.encode_to_vec()).await
                        {
                            break status;
                        }
                    }
                    RoutingStatsEvent::DeferredRoute(route) => {
                        if let Err(status) = send_grpc_message(
                            &mut stream,
                            route.project(&selectors).encode_to_vec(),
                        )
                        .await
                        {
                            break status;
                        }
                    }
                    RoutingStatsEvent::Malformed => {
                        break Status::new(
                            2,
                            "app/router/command: Upstream sent malformed statistics.",
                        );
                    }
                }
            }
        }
        Err(status) => status,
    };
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", status.code.to_string().parse().unwrap());
    if !status.message.is_empty() {
        trailers.insert(
            "grpc-message",
            encode_status_message(&status.message).parse().unwrap(),
        );
    }
    let _ = stream.send_trailers(trailers);
}

#[cfg(test)]
mod tests {
    use crate::features::{inbound::InboundManager, outbound::OutboundManager};
    use crate::{core::Instance, infra::conf::Config};
    use std::time::Duration;

    #[tokio::test]
    #[ignore = "requires Go and the baseline /root/Xray-core checkout"]
    async fn independent_xray_go_client_lists_and_removes_runtime_handlers() {
        tokio::time::timeout(Duration::from_secs(90), async {
            let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = reservation.local_addr().unwrap();
            let config: Config = serde_json::from_value(serde_json::json!({
                "inbounds": [{"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": addr.port()}],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            })).unwrap();
            let instance = Instance::new(config).unwrap();
            drop(reservation);
            instance.inbound_manager.start().await.unwrap();
            let api = instance.start_handler_api("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let output = tokio::process::Command::new("go")
                .arg("run").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/testing/interop/handler_api/client.go"))
                .arg(api.local_addr().to_string()).current_dir("/root/Xray-core")
                .kill_on_drop(true).output().await.unwrap();
            assert!(output.status.success(), "Go client failed: {}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            assert!(instance.inbound_manager.list_handlers().await.is_empty());
            assert!(instance.outbound_manager.list_handlers().await.is_empty());
            assert!(tokio::net::TcpStream::connect(addr).await.is_err());
            let address = api.local_addr();
            api.close().await;
            assert!(tokio::net::TcpStream::connect(address).await.is_err());
        }).await.expect("Go gRPC interop timed out");
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use crate::app::proxyman::command::command_pb::{
        AddInboundRequest, AddOutboundRequest, ListInboundsResponse, ListOutboundsResponse,
        RemoveInboundRequest, RemoveOutboundRequest,
    };
    use crate::core::{config_pb, wire};
    use crate::features::outbound::OutboundManager;
    use crate::{core::Instance, infra::conf::Config};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};

    async fn request(address: SocketAddr, path: &str, chunks: Vec<Bytes>) -> (u8, Vec<u8>) {
        timeout(Duration::from_secs(5), async {
            let stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let req = http::Request::builder()
                .method("POST")
                .uri(format!("http://{address}{path}"))
                .header("content-type", "application/grpc+proto")
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(req, chunks.is_empty()).unwrap();
            let count = chunks.len();
            for (index, chunk) in chunks.into_iter().enumerate() {
                send.send_data(chunk, index + 1 == count).unwrap();
            }
            let response = response.await.unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["content-type"], "application/grpc");
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                bytes.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            let trailers = body.trailers().await.unwrap().unwrap();
            let status = trailers["grpc-status"].to_str().unwrap().parse().unwrap();
            if status != 0 {
                eprintln!(
                    "{path} returned gRPC status {status}: {:?}",
                    trailers.get("grpc-message")
                );
            }
            driver.abort();
            (status, bytes)
        })
        .await
        .expect("gRPC transport request timed out")
    }

    fn envelope(body: &[u8]) -> Bytes {
        let mut frame = BytesMut::new();
        frame.put_u8(0);
        frame.put_u32(body.len() as u32);
        frame.extend_from_slice(body);
        frame.freeze()
    }

    fn typed<M: Message>(type_name: &str, message: &M) -> crate::common::serial::TypedMessage {
        crate::common::serial::TypedMessage::new(type_name, message.encode_to_vec())
    }

    fn loopback_receiver(port: u16) -> crate::common::serial::TypedMessage {
        typed(
            "xray.app.proxyman.ReceiverConfig",
            &wire::app::proxyman::ReceiverConfig {
                port_list: Some(wire::common::net::PortList {
                    range: vec![wire::common::net::PortRange {
                        from: u32::from(port),
                        to: u32::from(port),
                    }],
                }),
                listen: Some(wire::common::net::IpOrDomain {
                    address: Some(wire::common::net::ip_or_domain::Address::Ip(vec![
                        127, 0, 0, 1,
                    ])),
                }),
                ..Default::default()
            },
        )
    }

    #[tokio::test]
    async fn grpc_observatory_service_reports_status_and_health_ping() {
        use crate::app::observatory::HealthPingMeasurement;
        use crate::app::observatory::command::command_pb::GetOutboundStatusResponse;
        let config: Config = serde_json::from_value(serde_json::json!({
            "api": {"tag": "api", "listen": "127.0.0.1:0",
                    "services": ["ObservatoryService"]},
            "burstObservatory": {
                "subjectSelector": ["out-"],
                "pingConfig": {"destination": "http://127.0.0.1:9/generate_204"}
            },
            "outbounds": [{"tag": "out-a", "protocol": "freedom"}]
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        let burst = instance.burst_observatory.clone().unwrap();
        burst.record_status("out-a", true, 12, None);
        burst.record_health_ping(
            "out-a",
            HealthPingMeasurement {
                all: 4,
                fail: 1,
                deviation_ns: 100,
                average_ns: 12_000_000,
                max_ns: 20_000_000,
                min_ns: 5_000_000,
            },
        );
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (status, bytes) = request(
            api.local_addr(),
            &format!("{OBSERVATORY_XRAY}GetOutboundStatus"),
            vec![envelope(&[])],
        )
        .await;
        assert_eq!(status, 0);
        let response = GetOutboundStatusResponse::decode(&bytes[5..]).unwrap();
        let statuses = response.status.unwrap().status;
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].outbound_tag, "out-a");
        assert!(statuses[0].alive);
        assert_eq!(statuses[0].delay, 12);
        let health_ping = statuses[0].health_ping.clone().expect("health ping");
        assert_eq!((health_ping.all, health_ping.fail), (4, 1));
        assert_eq!(health_ping.average, 12_000_000);
        // Unknown method and unrequested service are gRPC status 12.
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{OBSERVATORY_XRAY}Nope"),
                vec![envelope(&[])]
            )
            .await
            .0,
            12
        );
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{XRAY}ListOutbounds"),
                vec![envelope(&[])]
            )
            .await
            .0,
            12
        );
        api.close().await;
    }

    #[tokio::test]
    async fn grpc_lists_and_removes_from_instance_with_split_envelope_and_alias() {
        let config = serde_json::from_value(serde_json::json!({
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (status, bytes) = request(
            api.local_addr(),
            &format!("{XRAY}ListOutbounds"),
            vec![Bytes::from_static(&[0, 0]), Bytes::from_static(&[0, 0, 0])],
        )
        .await;
        assert_eq!(status, 0);
        let list = ListOutboundsResponse::decode(&bytes[5..]).unwrap();
        assert_eq!(list.outbounds[0].tag, "direct");
        let remove = RemoveOutboundRequest {
            tag: "direct".into(),
        }
        .encode_to_vec();
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{V2RAY}RemoveOutbound"),
                vec![envelope(&remove)]
            )
            .await
            .0,
            0
        );
        assert!(instance.dispatcher.get_handler("direct").is_none());
        let address = api.local_addr();
        api.close().await;
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
    }

    #[tokio::test]
    async fn grpc_adds_runtime_http_inbound_and_freedom_outbound() {
        // Removal requires immediate release; the reservation handoff below
        // must not leave a window where the port is unowned.
        if crate::testing::run_listener_test_in_child().await {
            return;
        }
        let (reservation, reservation_addr) = crate::testing::reserve_tcp_port();
        let port = reservation_addr.port();
        let instance = Instance::new(Config::default()).unwrap();
        instance.outbound_manager.start().await.unwrap();
        instance.inbound_manager.start().await.unwrap();
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let inbound = config_pb::InboundHandlerConfig {
            tag: "runtime-http".into(),
            receiver_settings: Some(loopback_receiver(port)),
            proxy_settings: Some(typed(
                "xray.proxy.http.ServerConfig",
                &wire::proxy::http::ServerConfig {
                    accounts: std::collections::HashMap::from([("alice".into(), "secret".into())]),
                    user_level: 7,
                    ..Default::default()
                },
            )),
        };
        let (status, _) = request(
            api.local_addr(),
            &format!("{XRAY}AddInbound"),
            vec![envelope(
                &AddInboundRequest {
                    inbound: Some(inbound),
                }
                .encode_to_vec(),
            )],
        )
        .await;
        assert_eq!(status, 0);
        // The inbound now owns the port; releasing the reservation before
        // traffic keeps the kernel from load-balancing to it.
        drop(reservation);
        let mut connection = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("runtime inbound did not bind");
        connection
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut authentication_response = Vec::new();
        connection
            .read_to_end(&mut authentication_response)
            .await
            .unwrap();
        assert!(
            authentication_response.starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n")
        );

        let outbound = config_pb::OutboundHandlerConfig {
            tag: "runtime-direct".into(),
            proxy_settings: Some(typed(
                "xray.proxy.freedom.Config",
                &wire::proxy::freedom::Config::default(),
            )),
            ..Default::default()
        };
        let (status, _) = request(
            api.local_addr(),
            &format!("{V2RAY}AddOutbound"),
            vec![envelope(
                &AddOutboundRequest {
                    outbound: Some(outbound),
                }
                .encode_to_vec(),
            )],
        )
        .await;
        assert_eq!(status, 0);
        let (status, bytes) = request(
            api.local_addr(),
            &format!("{XRAY}ListInbounds"),
            vec![envelope(&[])],
        )
        .await;
        assert_eq!(status, 0);
        assert_eq!(
            ListInboundsResponse::decode(&bytes[5..])
                .unwrap()
                .inbounds
                .len(),
            1
        );
        let (status, bytes) = request(
            api.local_addr(),
            &format!("{XRAY}ListOutbounds"),
            vec![envelope(&[])],
        )
        .await;
        assert_eq!(status, 0);
        assert_eq!(
            ListOutboundsResponse::decode(&bytes[5..])
                .unwrap()
                .outbounds
                .len(),
            1
        );

        for (path, body) in [
            (
                format!("{XRAY}RemoveInbound"),
                RemoveInboundRequest {
                    tag: "runtime-http".into(),
                }
                .encode_to_vec(),
            ),
            (
                format!("{XRAY}RemoveOutbound"),
                RemoveOutboundRequest {
                    tag: "runtime-direct".into(),
                }
                .encode_to_vec(),
            ),
        ] {
            assert_eq!(
                request(api.local_addr(), &path, vec![envelope(&body)])
                    .await
                    .0,
                0
            );
        }
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
        );
        api.close().await;
    }

    #[tokio::test]
    async fn grpc_routing_service_lists_configured_rules() {
        use crate::app::router::command::command_pb::{ListRuleRequest, ListRuleResponse};
        use crate::infra::conf::xray::ConfigLoader;

        let config = ConfigLoader::load_from_json_value(serde_json::json!({
            "routing": {"rules": [{
                "ruleTag": "sourceIpBlock",
                "source": ["192.0.2.15"],
                "outboundTag": "direct",
                "balancerTag": "ignored"
            }, {
                "source": ["192.0.2.16"],
                "ruleTag": "你好",
                "balancerTag": "pool"
            }, {
                "network": "tcp",
                "outboundTag": "direct"
            }], "balancers": [{"tag": "pool", "selector": ["direct"]}]},
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "api": {
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["RoutingService"]
            }
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        for prefix in [ROUTING_XRAY, ROUTING_V2RAY] {
            let (status, bytes) = request(
                api.local_addr(),
                &format!("{prefix}ListRule"),
                vec![envelope(&ListRuleRequest {}.encode_to_vec())],
            )
            .await;
            assert_eq!(status, 0);
            let response = ListRuleResponse::decode(&bytes[5..]).unwrap();
            let labels: Vec<_> = response
                .rules
                .iter()
                .map(|rule| (rule.tag.as_str(), rule.rule_tag.as_str()))
                .collect();
            assert_eq!(
                labels,
                [("direct", "sourceIpBlock"), ("", "你好"), ("direct", "")]
            );
        }
        let (status, _) = request(
            api.local_addr(),
            &format!("{XRAY}ListOutbounds"),
            vec![envelope(&[])],
        )
        .await;
        assert_eq!(status, 12, "HandlerService must be explicitly enabled");
        api.close().await;
    }

    #[tokio::test]
    async fn grpc_balancer_info_and_override_aliases_share_dispatcher_state() {
        use crate::app::router::command::command_pb::{
            GetBalancerInfoRequest, GetBalancerInfoResponse, OverrideBalancerTargetRequest,
        };
        let config = serde_json::from_value(serde_json::json!({
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["RoutingService"]},
            "outbounds":[{"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[],"balancers":[{"tag":"pool","selector":["direct"]}]}
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        for prefix in [ROUTING_XRAY, ROUTING_V2RAY] {
            let body = OverrideBalancerTargetRequest {
                balancer_tag: "pool".into(),
                target: prefix.into(),
            }
            .encode_to_vec();
            assert_eq!(
                request(
                    api.local_addr(),
                    &format!("{prefix}OverrideBalancerTarget"),
                    vec![envelope(&body)]
                )
                .await
                .0,
                0
            );
            let body = GetBalancerInfoRequest { tag: "pool".into() }.encode_to_vec();
            let (status, bytes) = request(
                api.local_addr(),
                &format!("{prefix}GetBalancerInfo"),
                vec![envelope(&body)],
            )
            .await;
            assert_eq!(status, 0);
            let info = GetBalancerInfoResponse::decode(&bytes[5..])
                .unwrap()
                .balancer
                .unwrap();
            assert_eq!(info.r#override.unwrap().target, prefix);
            assert_eq!(info.principle_target.unwrap().tag, ["direct"]);
            assert_eq!(instance.router.get_override_target("pool").unwrap(), prefix);
            let body = GetBalancerInfoRequest {
                tag: "missing".into(),
            }
            .encode_to_vec();
            assert_eq!(
                request(
                    api.local_addr(),
                    &format!("{prefix}GetBalancerInfo"),
                    vec![envelope(&body)]
                )
                .await
                .0,
                2
            );
        }
        api.close().await;
    }

    #[tokio::test]
    async fn grpc_remove_rule_updates_shared_router_and_both_routing_interfaces() {
        use crate::app::router::command::command_pb::RemoveRuleRequest;
        use crate::common::net::{Address, Destination};
        use crate::common::protocol::SessionContext;
        use crate::features::routing::{
            Router as CoreRouter, RouterFeature, session::SessionRouteContext,
        };
        let config = serde_json::from_value(serde_json::json!({
            "api": {"tag": "api", "listen": "127.0.0.1:0", "services": ["RoutingService"]},
            "routing": {"rules": [
                {"ruleTag": "block-source", "network": "tcp", "outboundTag": "blocked"},
                {"network": "tcp", "outboundTag": "direct"}
            ]}
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        let clone = instance.router.as_ref().clone();
        let session = SessionContext::new(
            "socks",
            Destination::tcp(Address::Domain("test.invalid".into()), 80),
        );
        let context = SessionRouteContext::new(session.clone());
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        for (prefix, label, status, target) in [
            (ROUTING_XRAY, "", 2, "blocked"),
            (ROUTING_XRAY, "blocked", 0, "blocked"),
            (ROUTING_V2RAY, "block-source", 0, "direct"),
            (ROUTING_XRAY, "block-source", 0, "direct"),
        ] {
            let frame = envelope(
                &RemoveRuleRequest {
                    rule_tag: label.into(),
                }
                .encode_to_vec(),
            );
            assert_eq!(
                request(
                    api.local_addr(),
                    &format!("{prefix}RemoveRule"),
                    vec![frame]
                )
                .await
                .0,
                status
            );
            assert_eq!(clone.pick_outbound(&session).as_deref(), Some(target));
            assert_eq!(instance.router.pick_route(&context).await.unwrap(), target);
        }
        assert_eq!(instance.router.list_rule().len(), 1);
        api.close().await;
    }

    #[tokio::test]
    async fn grpc_routing_service_empty_rules_and_disabled_service() {
        for (services, expected_status) in [
            (vec!["RoutingService"], 0),
            (vec!["HandlerService", "RoutingService"], 0),
            (vec!["HandlerService"], 12),
        ] {
            let config = serde_json::from_value(serde_json::json!({
                "api": {"tag": "api", "listen": "127.0.0.1:0", "services": services}
            }))
            .unwrap();
            let instance = Instance::new(config).unwrap();
            let api = instance
                .start_handler_api("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let (status, bytes) = request(
                api.local_addr(),
                &format!("{ROUTING_XRAY}ListRule"),
                vec![envelope(&[])],
            )
            .await;
            assert_eq!(status, expected_status);
            if status == 0 {
                assert_eq!(bytes, [0, 0, 0, 0, 0]);
            }
            api.close().await;
        }
    }

    #[tokio::test]
    async fn grpc_add_rejects_missing_or_unsupported_runtime_settings() {
        let instance = Instance::new(Config::default()).unwrap();
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{XRAY}AddInbound"),
                vec![envelope(&AddInboundRequest::default().encode_to_vec())]
            )
            .await
            .0,
            2
        );
        let bad = config_pb::OutboundHandlerConfig {
            tag: "bad".into(),
            proxy_settings: Some(typed(
                "xray.proxy.freedom.Config",
                &wire::proxy::freedom::Config {
                    noises: vec![wire::proxy::freedom::Noise {
                        apply_to: "bogus".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            )),
            ..Default::default()
        };
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{XRAY}AddOutbound"),
                vec![envelope(
                    &AddOutboundRequest {
                        outbound: Some(bad),
                    }
                    .encode_to_vec(),
                )]
            )
            .await
            .0,
            2
        );
        assert!(instance.outbound_manager.list_handlers().await.is_empty());
        api.close().await;
    }

    #[tokio::test]
    async fn grpc_rejects_invalid_wire_compression_oversize_and_unknown_methods() {
        let instance = Instance::new(Config::default()).unwrap();
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let path = format!("{XRAY}ListOutbounds");
        for (wire, expected) in [
            (vec![], 13),
            (vec![0, 0], 13),
            (vec![1, 0, 0, 0, 0], 12),
            (vec![0, 0, 0, 0, 2, 1], 13),
            (vec![0, 0, 0, 0, 0, 0], 13),
            (vec![0, 0, 0x40, 0, 1], 8),
        ] {
            assert_eq!(
                request(api.local_addr(), &path, vec![Bytes::from(wire)])
                    .await
                    .0,
                expected
            );
        }
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{XRAY}RemoveOutbound"),
                vec![envelope(&[0xff])]
            )
            .await
            .0,
            13
        );
        assert_eq!(
            request(api.local_addr(), "/wrong.Service/List", vec![envelope(&[])])
                .await
                .0,
            12
        );
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{XRAY}AlterInbound"),
                vec![envelope(&[])]
            )
            .await
            .0,
            2
        );
        assert_eq!(
            request(
                api.local_addr(),
                &format!("{XRAY}RemoveInbound"),
                vec![envelope(&[])]
            )
            .await
            .0,
            2
        );
    }

    #[tokio::test]
    async fn grpc_responses_larger_than_http2_window_obey_flow_control() {
        use crate::features::outbound::OutboundManager;
        let instance = Instance::new(Config::default()).unwrap();
        for index in 0..1500 {
            instance
                .outbound_manager
                .add_handler(Arc::new(crate::proxy::freedom::Handler::new(format!(
                    "out-{index:04}-{}",
                    "x".repeat(64)
                ))))
                .await
                .unwrap();
        }
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (status, bytes) = request(
            api.local_addr(),
            &format!("{XRAY}ListOutbounds"),
            vec![envelope(&[])],
        )
        .await;
        assert_eq!(status, 0);
        assert!(bytes.len() > 65535);
        assert_eq!(
            ListOutboundsResponse::decode(&bytes[5..])
                .unwrap()
                .outbounds
                .len(),
            1500
        );
    }

    #[tokio::test]
    async fn json_api_listen_starts_with_instance_and_bind_failure_rolls_back() {
        let config: Config = serde_json::from_value(serde_json::json!({
            "api": {"tag": "api", "listen": "127.0.0.1:0", "services": ["HandlerService"]},
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap();
        let merged = crate::infra::conf::serial::builder::merge_configs(&[config]);
        let instance = Instance::new(merged).unwrap();
        instance.start().await.unwrap();
        let address = instance.handler_api_addr().unwrap();
        assert_eq!(
            request(
                address,
                &format!("{XRAY}ListOutbounds"),
                vec![envelope(&[])]
            )
            .await
            .0,
            0
        );
        assert!(instance.start().await.is_err());
        instance.close().unwrap();
        assert!(instance.handler_api_addr().is_none());

        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = occupied.local_addr().unwrap();
        let config: Config = serde_json::from_value(serde_json::json!({
            "api": {"tag": "api", "listen": address.to_string(), "services": ["HandlerService"]}
        }))
        .unwrap();
        let instance = Instance::new(config).unwrap();
        assert!(instance.start().await.is_err());
        assert!(!instance.is_running());
        assert!(instance.handler_api_addr().is_none());
    }

    #[tokio::test]
    async fn stats_api_uses_runtime_manager_and_retains_explicit_system_gap() {
        if crate::testing::run_listener_test_in_child().await {
            return;
        }
        use crate::app::stats::command::command_pb::{GetStatsRequest, GetStatsResponse};
        for services in [
            vec!["StatsService"],
            vec!["HandlerService", "RoutingService", "StatsService"],
        ] {
            let config: Config = serde_json::from_value(serde_json::json!({
                "stats": {},
                "api": {"tag": "api", "listen": "127.0.0.1:0", "services": services}
            }))
            .unwrap();
            let instance = Instance::new(config).unwrap();
            instance
                .stats_manager
                .register_counter("runtime-counter")
                .unwrap()
                .set(-123);
            let tasks = instance.start().await.unwrap();
            let address = instance.handler_api_addr().unwrap();
            for prefix in [STATS_XRAY, STATS_V2RAY] {
                let payload = GetStatsRequest {
                    name: "runtime-counter".into(),
                    reset: false,
                }
                .encode_to_vec();
                let (code, body) = request(
                    address,
                    &format!("{prefix}GetStats"),
                    vec![envelope(&payload)],
                )
                .await;
                assert_eq!(code, 0);
                assert_eq!(
                    GetStatsResponse::decode(&body[5..])
                        .unwrap()
                        .stat
                        .unwrap()
                        .value,
                    -123
                );
                let payload = GetStatsRequest {
                    name: "absent".into(),
                    reset: false,
                }
                .encode_to_vec();
                assert_eq!(
                    request(
                        address,
                        &format!("{prefix}GetStats"),
                        vec![envelope(&payload)]
                    )
                    .await
                    .0,
                    5
                );
                assert_eq!(
                    request(
                        address,
                        &format!("{prefix}GetSysStats"),
                        vec![envelope(&[])]
                    )
                    .await
                    .0,
                    0
                );
                assert_eq!(
                    request(
                        address,
                        &format!("{prefix}GetStats"),
                        vec![envelope(&[0xff])]
                    )
                    .await
                    .0,
                    13
                );
            }
            instance.close().unwrap();
            assert!(tokio::net::TcpStream::connect(address).await.is_err());
            for task in tasks {
                task.abort();
                let _ = task.await;
            }
        }
    }

    #[test]
    fn api_services_and_routed_listeners_follow_go() {
        // Empty tag is the only config error; routed (no listen),
        // ReflectionService and LoggerService are accepted, unknown
        // service names are ignored like Go.
        let config = serde_json::from_value(serde_json::json!({
            "api": {"tag": "", "listen": "127.0.0.1:0", "services": ["HandlerService"]}
        }))
        .unwrap();
        assert!(Instance::new(config).is_err());
        for api in [
            serde_json::json!({"tag": "api", "services": ["HandlerService"]}),
            serde_json::json!({"tag": "api", "listen": "127.0.0.1:0", "services": ["ReflectionService", "LoggerService", "BogusService"]}),
            serde_json::json!({"tag": "api", "listen": "/tmp/xray-api-test.sock", "services": []}),
        ] {
            let config = serde_json::from_value(serde_json::json!({"api": api})).unwrap();
            assert!(Instance::new(config).is_ok());
        }
    }

    #[tokio::test]
    async fn instance_shutdown_closes_api_even_if_guard_is_retained() {
        if crate::testing::run_listener_test_in_child().await {
            return;
        }
        let instance = Instance::new(Config::default()).unwrap();
        let api = instance
            .start_handler_api("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let address = api.local_addr();
        instance.close().unwrap();
        // No yield to the accept task before the port has to be reusable.
        let _replacement = std::net::TcpListener::bind(address).unwrap();
        drop(api);
    }
}

#[cfg(test)]
mod user_interop_tests {
    use super::*;
    use crate::{common::serial::TypedMessage, core::Instance, features::inbound::InboundManager};

    #[tokio::test]
    #[ignore = "requires Go and /root/Xray-core; uses stdio HTTP/2, no OS sockets"]
    async fn official_go_user_client_over_stdio_mutates_live_shadowsocks_registry() {
        tokio::time::timeout(std::time::Duration::from_secs(90), async {
            let instance = Instance::new(serde_json::from_str("{}").unwrap()).unwrap();
            let server =
                crate::proxy::shadowsocks::Server::from_protobuf("ss", Default::default()).unwrap();
            instance
                .inbound_manager
                .add_handler(Arc::new(server))
                .await
                .unwrap();
            let service = Arc::new(HandlerService::new(
                Some(instance.inbound_manager.clone()),
                None,
            ));
            let mut child = tokio::process::Command::new("go")
                .arg("run")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/testing/interop/handler_api/users_client.go"
                ))
                .current_dir("/root/Xray-core")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pipe = crate::common::net::CncConnection::new(
                child.stdout.take().unwrap(),
                child.stdin.take().unwrap(),
                None,
                None,
            );
            let task = tokio::spawn(async move {
                let mut connection = h2::server::handshake(pipe).await.unwrap();
                while let Some(request) = connection.accept().await {
                    let (request, respond) = match request {
                        Ok(request) => request,
                        Err(_) => break,
                    };
                    let service = service.clone();
                    tokio::spawn(async move {
                        serve(
                            request,
                            respond,
                            ApiServices {
                                handler: Some(service),
                                ..Default::default()
                            },
                        )
                        .await;
                    });
                }
            });
            let output = child.wait_with_output().await.unwrap();
            task.abort();
            let _ = task.await;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let handler = instance.inbound_manager.get_handler("ss").await.unwrap();
            assert_eq!(handler.user_manager().unwrap().get_users_count(), 3);
            assert!(handler.user_manager().unwrap().get_user("user1").is_none());
            // Mutations affect registry, not stored creation settings.
            let settings =
                TypedMessage::decode(handler.proxy_settings().unwrap().as_slice()).unwrap();
            assert!(
                crate::proxy::shadowsocks::config_pb::ServerConfig::decode(
                    settings.value.as_slice()
                )
                .unwrap()
                .users
                .is_empty()
            );
        })
        .await
        .expect("official Go user client stalled");
    }
}
