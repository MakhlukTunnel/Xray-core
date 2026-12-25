use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct CncConnection<R, W> {
    reader: R,
    writer: W,
    local_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
    on_close: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl<R, W> CncConnection<R, W> {
    pub fn new(
        reader: R,
        writer: W,
        local_addr: Option<SocketAddr>,
        remote_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            reader,
            writer,
            local_addr,
            remote_addr,
            on_close: None,
        }
    }
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }
    /// Release the backing link when its connection adapter is dropped.
    pub fn with_on_close(mut self, close: impl FnOnce() + Send + Sync + 'static) -> Self {
        self.on_close = Some(Box::new(close));
        self
    }
}

impl<R, W> Drop for CncConnection<R, W> {
    fn drop(&mut self) {
        if let Some(close) = self.on_close.take() {
            close();
        }
    }
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for CncConnection<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for CncConnection<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }
    // A TLS error can be sent in a single vectored write containing both
    // ChangeCipherSpec and the fatal alert. Preserve the link's capabilities.
    fn is_write_vectored(&self) -> bool {
        self.writer.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

// A BufferedReader and atomic MultiBuffer writer over the transport pipe.
// Pending AsyncWrite operations store only admission state, never payload bytes.
use crate::{
    common::{buf::MultiBuffer, errors::Error},
    transport::pipe::{Reader, Writer, impl_::PipeInner},
};
use std::future::Future;
type Pending<T> = Pin<Box<dyn Future<Output = T> + Send + Sync>>;
fn pipe_error(error: Error) -> std::io::Error {
    match error {
        Error::Io(error) => error,
        Error::Closed => std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "io: read/write on closed pipe",
        ),
        error => std::io::Error::other(error),
    }
}
pub struct PipeStream {
    reader: Reader,
    writer: Writer,
    cached: MultiBuffer,
    reading: Option<Pending<crate::common::errors::Result<MultiBuffer>>>,
    writing:
        Option<Pending<crate::common::errors::Result<tokio::sync::OwnedMutexGuard<PipeInner>>>>,
    shutting: Option<Pending<crate::common::errors::Result<()>>>,
    write_closed: bool,
}
impl PipeStream {
    pub fn new(reader: Reader, writer: Writer) -> Self {
        Self {
            reader,
            writer,
            cached: MultiBuffer::new(),
            reading: None,
            writing: None,
            shutting: None,
            write_closed: false,
        }
    }
    pub async fn close(&mut self) -> crate::common::errors::Result<()> {
        self.write_closed = true;
        self.writing = None;
        self.reading = None;
        self.reader.interrupt().await;
        self.writer.close().await
    }
}
impl AsyncRead for PipeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.cached.is_empty() {
            let count = self.cached.read_bytes(out.initialize_unfilled());
            out.advance(count);
            return Poll::Ready(Ok(()));
        }
        if self.reading.is_none() {
            let reader = self.reader.clone();
            self.reading = Some(Box::pin(async move { reader.read_multi_buffer().await }));
        }
        match self.reading.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.reading = None;
                match result {
                    Ok(mut data) => {
                        let count = data.read_bytes(out.initialize_unfilled());
                        out.advance(count);
                        self.cached = data;
                        Poll::Ready(Ok(()))
                    }
                    Err(Error::Eof) => Poll::Ready(Ok(())),
                    Err(error) => Poll::Ready(Err(pipe_error(error))),
                }
            }
        }
    }
}
impl AsyncWrite for PipeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(pipe_error(Error::Closed)));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.writing.is_none() {
            let pipe = self.writer.pipe.clone();
            self.writing = Some(Box::pin(async move { pipe.write_guard().await }));
        }
        let result = match self.writing.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result,
        };
        self.writing = None;
        match result {
            Err(error) => Poll::Ready(Err(pipe_error(error))),
            Ok(mut inner) => {
                if !inner.option.is_full(inner.data.len()) {
                    inner.data.append(&mut MultiBuffer::from_bytes(data));
                    self.writer.pipe.read_signal.notify_one();
                }
                Poll::Ready(Ok(data.len()))
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // No payload is buffered by poll_write when it returns Pending.
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.write_closed = true;
        self.writing = None;
        if self.shutting.is_none() {
            let writer = self.writer.clone();
            self.shutting = Some(Box::pin(async move { writer.close().await }));
        }
        match self.shutting.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.shutting = None;
                Poll::Ready(result.map_err(pipe_error))
            }
        }
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        let reader = self.reader.clone();
        let writer = self.writer.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                reader.interrupt().await;
                let _ = writer.close().await;
            });
        }
    }
}

#[cfg(test)]
mod pipe_tests {
    use super::*;
    use crate::common::stream_ext::FutureExt;
    use crate::{
        common::buf::Buffer,
        transport::pipe::{PipeOption, new_pipe},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn pair(limit: i32) -> (PipeStream, Reader, Writer) {
        let (incoming, incoming_writer) = new_pipe(PipeOption {
            limit,
            discard_overflow: false,
        });
        let (outgoing, outgoing_writer) = new_pipe(PipeOption {
            limit,
            discard_overflow: false,
        });
        (
            PipeStream::new(incoming, outgoing_writer),
            outgoing,
            incoming_writer,
        )
    }
    #[tokio::test]
    async fn link_writes_multiple_tls_records_in_one_call() {
        use std::io::IoSlice;
        let (stream, mut peer) = tokio::io::duplex(30);
        let (reader, writer) = tokio::io::split(stream);
        let mut link = CncConnection::new(reader, writer, None, None);
        assert!(link.is_write_vectored());
        let records = [IoSlice::new(&[1; 6]), IoSlice::new(&[2; 24])];
        assert_eq!(link.write_vectored(&records).await.unwrap(), 30);
        link.shutdown().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, [&[1; 6][..], &[2; 24]].concat());
    }
    #[tokio::test]
    async fn cancelled_write_never_replays_old_payload_and_flush_does_not_commit_it() {
        let (mut stream, reader, _) = pair(0);
        stream.write_all(b"first").await.unwrap();
        assert!(stream.write(b"cancelled").now_or_never().is_none());
        stream.flush().await.unwrap();
        assert_eq!(reader.read_multi_buffer().await.unwrap().to_vec(), b"first");
        stream.write_all(b"replacement").await.unwrap();
        assert_eq!(
            reader.read_multi_buffer().await.unwrap().to_vec(),
            b"replacement"
        );
        assert!(reader.read_multi_buffer().now_or_never().is_none());
    }
    #[tokio::test]
    async fn one_large_write_is_atomic_and_preserves_pipe_overshoot_semantics() {
        let (mut stream, reader, _) = pair(0);
        let bytes = vec![42; 32769];
        assert_eq!(stream.write(&bytes).await.unwrap(), bytes.len());
        assert!(stream.write(b"blocked").now_or_never().is_none());
        let batch = reader.read_multi_buffer().await.unwrap();
        assert_eq!(batch.to_vec(), bytes);
        assert_eq!(batch.buffers().len(), 5);
        stream.shutdown().await.unwrap();
        assert!(matches!(reader.read_multi_buffer().await, Err(Error::Eof)));
        assert_eq!(
            stream.write(b"").await.unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }
    #[tokio::test]
    async fn partial_reads_cache_full_batch_and_preserve_half_close() {
        let (mut stream, reader, writer) = pair(0);
        writer
            .write_buffer(Buffer::from_bytes(b"abcdef"))
            .await
            .unwrap();
        let mut first = [0; 2];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"ab");
        writer
            .write_buffer(Buffer::from_bytes(b"gh"))
            .await
            .unwrap();
        writer.close().await.unwrap();
        let mut rest = vec![];
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"cdefgh");
        stream.write_all(b"still writing").await.unwrap();
        assert_eq!(
            reader.read_multi_buffer().await.unwrap().to_vec(),
            b"still writing"
        );
        stream.shutdown().await.unwrap();
        assert!(matches!(reader.read_multi_buffer().await, Err(Error::Eof)));
    }
    #[tokio::test]
    async fn cancelled_read_can_be_repolled_and_drop_closes_both_pipes() {
        let (mut stream, reader, writer) = pair(0);
        let mut buffer = [0; 3];
        assert!(stream.read(&mut buffer).now_or_never().is_none());
        writer
            .write_buffer(Buffer::from_bytes(b"new"))
            .await
            .unwrap();
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"new");
        drop(stream);
        assert!(matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                reader.read_multi_buffer()
            )
            .await
            .unwrap(),
            Err(Error::Eof)
        ));
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            writer.write_buffer(Buffer::from_bytes(b"late")).await,
            Err(Error::Closed)
        ));
    }
}

#[cfg(test)]
mod differential {
    use super::*;
    use crate::transport::pipe::{PipeOption, new_pipe};
    use tokio::io::AsyncReadExt;
    #[tokio::test]
    async fn buffered_reads_and_close_match_actual_go_cnc() {
        let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../testing/interop/cnc/testdata/xray_cnc.json"
        ))
        .unwrap();
        for (index, case) in cases.iter().enumerate() {
            let (reader, writer) = new_pipe(PipeOption {
                limit: 0,
                discard_overflow: false,
            });
            let mut stream = PipeStream::new(reader, writer.clone());
            let bytes: Vec<u8> = (0..case["size"].as_u64().unwrap())
                .map(|i| (i % 251) as u8)
                .collect();
            writer
                .write_multi_buffer(MultiBuffer::from_bytes(&bytes))
                .await
                .unwrap();
            writer.close().await.unwrap();
            for (step, (length, expected)) in case["reads"]
                .as_array()
                .unwrap()
                .iter()
                .zip(case["results"].as_array().unwrap())
                .enumerate()
            {
                if step as i64 == case["closeAfter"].as_i64().unwrap() {
                    stream.close().await.unwrap();
                }
                let mut data = vec![0; length.as_u64().unwrap() as usize];
                let (count, error) = match stream.read(&mut data).await {
                    Ok(0) => (0, "eof"),
                    Ok(n) => (n, ""),
                    Err(_) => (0, "closed"),
                };
                assert_eq!(
                    crate::common::hex::encode(&data[..count]),
                    expected["data"].as_str().unwrap(),
                    "case {index} step {step}"
                );
                assert_eq!(
                    error,
                    expected["error"].as_str().unwrap(),
                    "case {index} step {step}"
                );
                assert_eq!(
                    writer.len().await,
                    expected["queued"].as_u64().unwrap() as usize
                );
            }
        }
    }
}
