//! H2 requests share a connection; packet admission waits for END_STREAM flush,
//! independently of response headers/body, like net/http's WroteRequest trace.
use super::http::{Body, Reader};
use crate::common::http_body::BodyExt;
use crate::common::net::BoxStream;
use bytes::Bytes;
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

type Writes = Arc<Mutex<HashMap<u32, CancellationToken>>>;
#[derive(Clone)]
pub(super) struct Client {
    sender: h2::client::SendRequest<Bytes>,
    writes: Writes,
    pub dead: CancellationToken,
}
impl Client {
    pub async fn connect(stream: BoxStream, lifetime: CancellationToken) -> io::Result<Self> {
        let writes = Writes::default();
        let io = WriteTrace {
            stream,
            writes: writes.clone(),
            preface: 24,
            header: [0; 9],
            header_len: 0,
            left: 0,
            end: None,
            continuation_end: None,
            completed: Vec::new(),
        };
        let (sender, connection) = crate::transport::internet::internet::go_http2_client()
            .handshake(io)
            .await
            .map_err(io::Error::other)?;
        let dead = CancellationToken::new();
        let finished = dead.clone();
        let pending = writes.clone();
        tokio::spawn(async move {
            tokio::select! {_=lifetime.cancelled()=>{},_=connection=>{}}
            finished.cancel();
            for (_, write) in pending.lock().unwrap().drain() {
                write.cancel();
            }
        });
        Ok(Self {
            sender,
            writes,
            dead,
        })
    }
    pub fn can_take_request(&self) -> bool {
        if self.dead.is_cancelled()
            || self.sender.num_active_streams() >= self.sender.current_max_send_streams()
        {
            return false;
        }
        let mut sender = self.sender.clone();
        matches!(
            sender.poll_ready(&mut Context::from_waker(futures::task::noop_waker_ref())),
            Poll::Ready(Ok(()))
        )
    }
    // Allocate the stream while the caller holds the pool lock. A spawned
    // future must not leave an uncounted reservation for concurrent callers.
    pub fn request(
        &self,
        request: http::Request<Body>,
        wrote: Option<CancellationToken>,
        stop: CancellationToken,
    ) -> io::Result<impl Future<Output = io::Result<http::Response<Reader>>> + Send + use<>> {
        let (parts, mut body) = request.into_parts();
        let empty = hyper::body::Body::is_end_stream(&body);
        let request = http::Request::from_parts(parts, ());
        let mut sender = self.sender.clone();
        // Register before the driver can report a flushed END_STREAM. The
        // h2 send_request call only queues frames and never polls the socket.
        let (response, mut upload) = {
            let mut writes = self.writes.lock().unwrap();
            let (response, upload) = sender
                .send_request(request, empty)
                .map_err(io::Error::other)?;
            if let Some(wrote) = wrote {
                writes.insert(upload.stream_id().as_u32(), wrote);
            }
            (response, upload)
        };
        let id = upload.stream_id().as_u32();
        let trace = TraceLease {
            writes: self.writes.clone(),
            id,
        };
        let writes = self.writes.clone();
        let writes_on_error = self.writes.clone();
        Ok(async move {
            let send = tokio::spawn(async move {
                let result = async {
                    if empty {
                        return Ok(());
                    }
                    while let Some(frame) = body.frame().await {
                        let frame = frame?;
                        if let Ok(mut data) = frame.into_data() {
                            while !data.is_empty() {
                                upload.reserve_capacity(data.len());
                                let capacity =
                                    futures::future::poll_fn(|cx| upload.poll_capacity(cx))
                                        .await
                                        .ok_or_else(|| io::Error::other("H2 upload closed"))?
                                        .map_err(io::Error::other)?;
                                if capacity == 0 {
                                    continue;
                                }
                                let chunk = data.split_to(capacity.min(data.len()));
                                upload.send_data(chunk, false).map_err(io::Error::other)?;
                            }
                        }
                    }
                    upload
                        .send_data(Bytes::new(), true)
                        .map_err(io::Error::other)
                }
                .await;
                if result.is_err() {
                    upload.send_reset(h2::Reason::CANCEL);
                    if let Some(write) = writes.lock().unwrap().remove(&id) {
                        write.cancel();
                    }
                }
                result
            });
            let mut send = AbortUpload(Some(send));
            let result = tokio::select! {
                _=stop.cancelled()=>Err(io::Error::other("H2 request canceled")),
                response=response=>response.map_err(io::Error::other),
            };
            // A response can precede completion of a streaming request body. Keep
            // the producer alive until that response body is dropped/canceled.
            match result {
                Ok(response) => Ok(response.map(|body| {
                    Box::pin(ResponseReader {
                        body,
                        chunk: Bytes::new(),
                        stop,
                        upload: send.0.take(),
                        _trace: trace,
                    }) as Reader
                })),
                Err(err) => {
                    if let Some(write) = writes_on_error.lock().unwrap().remove(&id) {
                        write.cancel();
                    }
                    Err(err)
                }
            }
        })
    }
}
struct AbortUpload(Option<tokio::task::JoinHandle<io::Result<()>>>);
struct TraceLease {
    writes: Writes,
    id: u32,
}
impl Drop for TraceLease {
    fn drop(&mut self) {
        if let Some(write) = self.writes.lock().unwrap().remove(&self.id) {
            write.cancel();
        }
    }
}
impl Drop for AbortUpload {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}
struct ResponseReader {
    _trace: TraceLease,
    body: h2::RecvStream,
    chunk: Bytes,
    stop: CancellationToken,
    upload: Option<tokio::task::JoinHandle<io::Result<()>>>,
}
impl Drop for ResponseReader {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = &self.upload {
            task.abort();
        }
    }
}
impl AsyncRead for ResponseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.chunk.is_empty() {
                let n = buf.remaining().min(self.chunk.len());
                let data = self.chunk.split_to(n);
                buf.put_slice(&data);
                self.body
                    .flow_control()
                    .release_capacity(n)
                    .map_err(io::Error::other)?;
                return Poll::Ready(Ok(()));
            }
            match self.body.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Some(Ok(data))) => self.chunk = data,
            }
        }
    }
}
struct WriteTrace {
    stream: BoxStream,
    writes: Writes,
    preface: usize,
    header: [u8; 9],
    header_len: usize,
    left: usize,
    end: Option<u32>,
    continuation_end: Option<u32>,
    completed: Vec<u32>,
}
impl WriteTrace {
    fn accepted(&mut self, mut bytes: &[u8]) {
        let skip = self.preface.min(bytes.len());
        self.preface -= skip;
        bytes = &bytes[skip..];
        while !bytes.is_empty() {
            if self.header_len < 9 {
                let n = (9 - self.header_len).min(bytes.len());
                self.header[self.header_len..self.header_len + n].copy_from_slice(&bytes[..n]);
                self.header_len += n;
                bytes = &bytes[n..];
                if self.header_len < 9 {
                    break;
                }
                self.left = (usize::from(self.header[0]) << 16)
                    | (usize::from(self.header[1]) << 8)
                    | usize::from(self.header[2]);
                let id = u32::from_be_bytes(self.header[5..9].try_into().unwrap()) & 0x7fff_ffff;
                self.end = None;
                match (self.header[3], self.header[4]) {
                    (0, flags) if flags & 1 != 0 => self.end = Some(id),
                    (1, flags) if flags & 1 != 0 => {
                        if flags & 4 != 0 {
                            self.end = Some(id);
                        } else {
                            self.continuation_end = Some(id);
                        }
                    }
                    (9, flags) if flags & 4 != 0 && self.continuation_end == Some(id) => {
                        self.end = self.continuation_end.take();
                    }
                    _ => {}
                }
            }
            let n = self.left.min(bytes.len());
            self.left -= n;
            bytes = &bytes[n..];
            if self.left == 0 {
                if let Some(id) = self.end.take() {
                    self.completed.push(id);
                }
                self.header_len = 0;
            }
        }
    }
}
impl AsyncRead for WriteTrace {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_read(cx, buf)
    }
}
impl AsyncWrite for WriteTrace {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.stream.as_mut().poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                self.accepted(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.stream.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                let completed = std::mem::take(&mut self.completed);
                let mut writes = self.writes.lock().unwrap();
                for id in completed {
                    if let Some(write) = writes.remove(&id) {
                        write.cancel();
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn write_trace_requires_final_header_continuation_and_complete_data_frame() {
        let (io, _) = tokio::io::duplex(1024);
        let mut trace = WriteTrace {
            stream: Box::pin(io),
            writes: Writes::default(),
            preface: 24,
            header: [0; 9],
            header_len: 0,
            left: 0,
            end: None,
            continuation_end: None,
            completed: Vec::new(),
        };
        trace.accepted(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        // HEADERS END_STREAM alone does not finish a fragmented header block.
        let headers = [0, 0, 2, 1, 1, 0, 0, 0, 1, 17, 18];
        for byte in headers {
            trace.accepted(&[byte]);
        }
        assert!(trace.completed.is_empty());
        trace.accepted(&[0, 0, 2, 9, 4, 0, 0, 0, 1, 19]);
        assert!(trace.completed.is_empty());
        trace.accepted(&[20]);
        assert_eq!(trace.completed, vec![1]);
        trace.completed.clear();
        trace.accepted(&[0, 0, 2, 0, 1, 0, 0, 0, 3, 21]);
        assert!(trace.completed.is_empty());
        trace.accepted(&[22]);
        assert_eq!(trace.completed, vec![3]);
    }
}
