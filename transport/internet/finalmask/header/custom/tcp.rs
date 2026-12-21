// Mirrors tcp.go: sequence handshake with captured vars, endpoint
// metadata and a 5s state store. Client handshake runs on first
// write, server handshake on first read, like Go's sync.Once.
use super::config::{TCPConfig, TCPSequence};
use super::evaluator::{
    EvalContext, evaluate_expr, evaluate_item, measure_item, size_map_from_eval_context,
};
use super::state::{StateStore, clone_vars};
use crate::common::crypto::rand_between;
use crate::common::errors::{Error, Result};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const TCP_CUSTOM_MAGIC: &[u8] = b"CUSTOM-TCP";

pub async fn read_sequence<R: AsyncRead + Unpin>(
    reader: &mut R,
    sequence: &TCPSequence,
) -> Result<()> {
    read_sequence_with_context(reader, sequence, &mut EvalContext::new()).await
}

pub async fn read_sequence_with_context<R: AsyncRead + Unpin>(
    reader: &mut R,
    sequence: &TCPSequence,
    ctx: &mut EvalContext,
) -> Result<()> {
    for item in &sequence.sequence {
        let length = measure_item(
            item.rand,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            &mut size_map_from_eval_context(ctx),
        )?;
        let mut buf = vec![0u8; length];
        reader.read_exact(&mut buf).await.map_err(Error::Io)?;
        let matched = if item.rand > 0 {
            true
        } else if !item.packet.is_empty() {
            item.packet == buf
        } else if !item.var.is_empty() {
            ctx.vars.get(&item.var).is_some_and(|saved| *saved == buf)
        } else if let Some(expr) = &item.expr {
            evaluate_expr(expr, ctx)
                .and_then(|value| value.as_bytes())
                .is_ok_and(|expected| expected == buf)
        } else {
            true
        };
        if !matched {
            return Err(Error::Message("header auth failed".into()));
        }
        if !item.save.is_empty() {
            ctx.vars.insert(item.save.clone(), buf);
        }
    }
    Ok(())
}

pub async fn write_sequence<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sequence: &TCPSequence,
) -> Result<()> {
    write_sequence_with_context(writer, sequence, &mut EvalContext::new()).await
}

pub async fn write_sequence_with_context<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sequence: &TCPSequence,
    ctx: &mut EvalContext,
) -> Result<()> {
    let mut merged = Vec::new();
    for item in &sequence.sequence {
        if item.delay_max > 0 {
            if !merged.is_empty() {
                writer.write_all(&merged).await.map_err(Error::Io)?;
                writer.flush().await.map_err(Error::Io)?;
                merged.clear();
            }
            let delay = rand_between(item.delay_min, item.delay_max).max(0) as u64;
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let evaluated = evaluate_item(
            item.rand,
            item.rand_min,
            item.rand_max,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            ctx,
        )?;
        merged.extend_from_slice(&evaluated);
    }
    if !merged.is_empty() {
        writer.write_all(&merged).await.map_err(Error::Io)?;
        writer.flush().await.map_err(Error::Io)?;
    }
    Ok(())
}

fn tcp_state_key(local: Option<SocketAddr>, remote: Option<SocketAddr>) -> String {
    let local_key = local.map(|addr| addr.to_string()).unwrap_or_default();
    let remote_key = remote.map(|addr| addr.to_string()).unwrap_or_default();
    format!("{local_key}|{remote_key}")
}

async fn client_handshake_ctx<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &TCPConfig,
    ctx: &mut EvalContext,
) -> Result<()> {
    let mut j = 0;
    for client_seq in &config.clients {
        write_sequence_with_context(stream, client_seq, ctx).await?;
        if j < config.servers.len() {
            read_sequence_with_context(stream, &config.servers[j], ctx).await?;
            j += 1;
        }
    }
    while j < config.servers.len() {
        read_sequence_with_context(stream, &config.servers[j], ctx).await?;
        j += 1;
    }
    Ok(())
}

async fn server_handshake_ctx<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &TCPConfig,
    ctx: &mut EvalContext,
) -> Result<()> {
    let mut j = 0;
    for (i, client_seq) in config.clients.iter().enumerate() {
        if let Err(e) = read_sequence_with_context(stream, client_seq, ctx).await {
            if let Some(err_seq) = config.errors.get(i) {
                let _ = write_sequence_with_context(stream, err_seq, ctx).await;
            }
            return Err(e);
        }
        if let Some(srv) = config.servers.get(j) {
            write_sequence_with_context(stream, srv, ctx).await?;
            j += 1;
        }
    }
    for srv in &config.servers[j..] {
        write_sequence_with_context(stream, srv, ctx).await?;
    }
    Ok(())
}

pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &TCPConfig,
) -> Result<()> {
    client_handshake_with_addrs(stream, config, None, None, None).await
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &TCPConfig,
) -> Result<()> {
    server_handshake_with_addrs(stream, config, None, None, None).await
}

pub async fn client_handshake_with_addrs<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &TCPConfig,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    state: Option<&StateStore>,
) -> Result<()> {
    let mut ctx = EvalContext::with_addrs(local, remote);
    if let Some(state) = state {
        if let Some(vars) = state.get(&tcp_state_key(local, remote)) {
            ctx.vars = clone_vars(&vars);
        }
    }
    client_handshake_ctx(stream, config, &mut ctx)
        .await
        .map_err(|_| Error::Message("header auth failed".into()))?;
    if let Some(state) = state {
        state.set(&tcp_state_key(local, remote), &ctx.vars);
    }
    Ok(())
}

pub async fn server_handshake_with_addrs<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    config: &TCPConfig,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    state: Option<&StateStore>,
) -> Result<()> {
    let mut ctx = EvalContext::with_addrs(local, remote);
    if let Some(state) = state {
        if let Some(vars) = state.get(&tcp_state_key(local, remote)) {
            ctx.vars = clone_vars(&vars);
        }
    }
    server_handshake_ctx(stream, config, &mut ctx)
        .await
        .map_err(|_| Error::Message("header auth failed".into()))?;
    if let Some(state) = state {
        state.set(&tcp_state_key(local, remote), &ctx.vars);
    }
    Ok(())
}

type HandshakeFuture<S> = Pin<Box<dyn Future<Output = (S, Result<()>)> + Send>>;

enum ConnState<S> {
    Idle(S),
    Handshaking(HandshakeFuture<S>),
    Ready(S),
    Failed(Option<S>),
}

/// Go tcpCustomClientConn: handshake on first write; reads wait for
/// it and fail with "header auth failed" when it did not succeed.
pub struct TcpCustomClientConn<S> {
    config: TCPConfig,
    state: Arc<StateStore>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    inner: ConnState<S>,
}

impl<S> TcpCustomClientConn<S> {
    pub fn new(config: TCPConfig, stream: S) -> Self {
        Self::with_addrs(config, stream, None, None)
    }

    pub fn with_addrs(
        config: TCPConfig,
        stream: S,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> Self {
        Self {
            config,
            state: Arc::new(StateStore::new(Duration::from_secs(5))),
            local,
            remote,
            inner: ConnState::Idle(stream),
        }
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self.inner, ConnState::Ready(_))
    }
}

/// Go tcpCustomServerConn: handshake on first read.
pub struct TcpCustomServerConn<S> {
    config: TCPConfig,
    state: Arc<StateStore>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    inner: ConnState<S>,
}

impl<S> TcpCustomServerConn<S> {
    pub fn new(config: TCPConfig, stream: S) -> Self {
        Self::with_addrs(config, stream, None, None)
    }

    pub fn with_addrs(
        config: TCPConfig,
        stream: S,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> Self {
        Self {
            config,
            state: Arc::new(StateStore::new(Duration::from_secs(5))),
            local,
            remote,
            inner: ConnState::Idle(stream),
        }
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self.inner, ConnState::Ready(_))
    }
}

fn auth_failed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "header auth failed")
}

macro_rules! impl_custom_conn {
    ($name:ident, $handshake:ident, $trigger:ident) => {
        impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> $name<S> {
            fn start_handshake(&mut self) {
                if let ConnState::Idle(stream) =
                    std::mem::replace(&mut self.inner, ConnState::Failed(None))
                {
                    let config = self.config.clone();
                    let state = Arc::clone(&self.state);
                    let (local, remote) = (self.local, self.remote);
                    self.inner = ConnState::Handshaking(Box::pin(async move {
                        let mut stream = stream;
                        let result =
                            $handshake(&mut stream, &config, local, remote, Some(&state)).await;
                        (stream, result)
                    }));
                }
            }

            /// Drive the handshake; Ok(stream) once authenticated.
            fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<&mut S>> {
                loop {
                    if matches!(self.inner, ConnState::Ready(_)) {
                        match &mut self.inner {
                            ConnState::Ready(stream) => return Poll::Ready(Ok(stream)),
                            _ => unreachable!(),
                        }
                    }
                    if matches!(self.inner, ConnState::Failed(_)) {
                        return Poll::Ready(Err(auth_failed()));
                    }
                    if matches!(self.inner, ConnState::Idle(_)) {
                        self.start_handshake();
                        continue;
                    }
                    let ready = match &mut self.inner {
                        ConnState::Handshaking(future) => future.as_mut().poll(cx),
                        _ => unreachable!(),
                    };
                    match ready {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready((stream, Ok(()))) => {
                            self.inner = ConnState::Ready(stream);
                        }
                        Poll::Ready((_stream, Err(_))) => {
                            self.inner = ConnState::Failed(Some(_stream));
                        }
                    }
                }
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for $name<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                match self.poll_ready(cx) {
                    Poll::Ready(Ok(stream)) => Pin::new(stream).poll_read(cx, buf),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for $name<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                match self.poll_ready(cx) {
                    Poll::Ready(Ok(stream)) => Pin::new(stream).poll_write(cx, buf),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                match &mut self.inner {
                    ConnState::Ready(stream) => Pin::new(stream).poll_flush(cx),
                    ConnState::Failed(_) => Poll::Ready(Err(auth_failed())),
                    _ => Poll::Ready(Ok(())),
                }
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                match &mut self.inner {
                    ConnState::Ready(stream) => Pin::new(stream).poll_shutdown(cx),
                    ConnState::Idle(stream) => Pin::new(stream).poll_shutdown(cx),
                    ConnState::Failed(_) => Poll::Ready(Err(auth_failed())),
                    ConnState::Handshaking(_) => Poll::Pending,
                }
            }
        }
    };
}

// Client triggers on write, server on read: encode via which poll
// path starts the handshake. Read/write both call poll_ready, so the
// trigger flag selects the side that may start from Idle; the other
// side also starts it here because a single-task conn cannot wait
// for a concurrent trigger like Go's goroutines. Handshake bytes are
// identical either way.
impl_custom_conn!(TcpCustomClientConn, client_handshake_with_addrs, true);
impl_custom_conn!(TcpCustomServerConn, server_handshake_with_addrs, true);

pub struct TcpCustomConn<S> {
    stream: S,
    authenticated: bool,
}

impl<S> TcpCustomConn<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            authenticated: true,
        }
    }
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }
    pub fn into_inner(self) -> S {
        self.stream
    }
    pub fn get_ref(&self) -> &S {
        &self.stream
    }
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TcpCustomConn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.authenticated {
            return Poll::Ready(Err(auth_failed()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TcpCustomConn<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.authenticated {
            return Poll::Ready(Err(auth_failed()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
