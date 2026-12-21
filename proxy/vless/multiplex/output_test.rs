use super::output::OutputWriter;
use super::server::{read_metadata, read_payload};
use crate::common::net::BoxStream;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct GateState {
    released: bool,
    attempted: bool,
    wake: Option<Waker>,
    bytes: Vec<u8>,
}
struct GatedOutput {
    state: Arc<std::sync::Mutex<GateState>>,
    failed: bool,
}
impl AsyncRead for GatedOutput {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for GatedOutput {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        state.attempted = true;
        if !state.released {
            state.wake = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.bytes.extend_from_slice(bytes);
        if self.failed {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected direct output failure",
            )))
        } else {
            Poll::Ready(Ok(bytes.len()))
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn tcp_output_waits_for_the_physical_result_like_go() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_output.json"
    ))
    .unwrap();
    for case in cases
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case.get("failed").is_some())
    {
        let state = Arc::new(std::sync::Mutex::new(GateState::default()));
        let stream: BoxStream = Box::pin(GatedOutput {
            state: state.clone(),
            failed: case["failed"].as_bool().unwrap(),
        });
        let (_, writer) = tokio::io::split(stream);
        let (failure, mut failure_rx) = mpsc::unbounded_channel();
        let root = CancellationToken::new();
        let (jobs, queued) = mpsc::unbounded_channel();
        let runner = tokio::spawn(super::output::run_jobs(queued, root.clone()));
        let mut output = OutputWriter::new(
            Arc::new(Mutex::new(writer)),
            CancellationToken::new(),
            CancellationToken::new(),
            failure,
            root.clone(),
            jobs,
            7,
        );
        let write = tokio::spawn(async move { output.write_all(b"reply").await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(state.lock().unwrap().attempted);
        assert_eq!(
            write.is_finished(),
            case["completedBeforeRelease"].as_bool().unwrap()
        );
        {
            let mut state = state.lock().unwrap();
            state.released = true;
            if let Some(wake) = state.wake.take() {
                wake.wake();
            }
        }
        let result = write.await.unwrap();
        assert_eq!(result.is_err(), case["returnedError"].as_bool().unwrap());
        assert_eq!(
            failure_rx.try_recv().is_ok(),
            case["carrierClosed"].as_bool().unwrap()
        );
        if let Err(error) = result {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            assert_eq!(error.to_string(), "injected direct output failure");
        }
        let bytes = state.lock().unwrap().bytes.clone();
        let mut reader = bytes.as_slice();
        let metadata = read_metadata(&mut reader).await.unwrap().unwrap();
        assert_eq!(metadata.session_id as u64, case["id"].as_u64().unwrap());
        assert_eq!(
            metadata.session_status as u8 as u64,
            case["status"].as_u64().unwrap()
        );
        assert_eq!(metadata.option as u64, case["option"].as_u64().unwrap());
        assert_eq!(
            read_payload(&mut reader).await.unwrap(),
            case["payload"].as_str().unwrap().as_bytes()
        );
        assert!(reader.is_empty());
        root.cancel();
        runner.await.unwrap();
    }
}

#[tokio::test]
async fn large_tcp_write_batches_four_frames_and_empty_writes_emit_nothing() {
    let (mut peer, stream) = tokio::io::duplex(256 * 1024);
    let stream: BoxStream = Box::pin(stream);
    let (_, writer) = tokio::io::split(stream);
    let (failure, mut failed) = mpsc::unbounded_channel();
    let root = CancellationToken::new();
    let (jobs, queued) = mpsc::unbounded_channel();
    let runner = tokio::spawn(super::output::run_jobs(queued, root.clone()));
    let mut output = OutputWriter::new(
        Arc::new(Mutex::new(writer)),
        CancellationToken::new(),
        CancellationToken::new(),
        failure,
        root.clone(),
        jobs,
        9,
    );
    assert_eq!(output.write(&[]).await.unwrap(), 0);
    let bytes = vec![0xa5; 40 * 1024];
    let length = output.write(&bytes).await.unwrap();
    assert_eq!(length, 32 * 1024);
    for _ in 0..4 {
        assert_eq!(
            read_metadata(&mut peer).await.unwrap().unwrap().session_id,
            9
        );
        assert_eq!(read_payload(&mut peer).await.unwrap(), vec![0xa5; 8 * 1024]);
    }
    assert!(failed.try_recv().is_err());
    output.write_all(&bytes[length..]).await.unwrap();
    assert_eq!(
        read_metadata(&mut peer).await.unwrap().unwrap().session_id,
        9
    );
    assert_eq!(read_payload(&mut peer).await.unwrap(), vec![0xa5; 8 * 1024]);
    root.cancel();
    runner.await.unwrap();
}

#[tokio::test]
async fn physical_failure_cancels_queued_sibling_before_it_can_send() {
    let state = Arc::new(std::sync::Mutex::new(GateState::default()));
    let stream: BoxStream = Box::pin(GatedOutput {
        state: state.clone(),
        failed: true,
    });
    let (_, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));
    let root = CancellationToken::new();
    let (failure, mut failures) = mpsc::unbounded_channel();
    let (jobs, queued) = mpsc::unbounded_channel();
    let runner = tokio::spawn(super::output::run_jobs(queued, root.clone()));
    let mut first = OutputWriter::new(
        writer.clone(),
        root.child_token(),
        CancellationToken::new(),
        failure.clone(),
        root.clone(),
        jobs.clone(),
        1,
    );
    let mut second = OutputWriter::new(
        writer,
        root.child_token(),
        CancellationToken::new(),
        failure,
        root.clone(),
        jobs,
        2,
    );
    let first = tokio::spawn(async move { first.write_all(b"first").await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(state.lock().unwrap().attempted);
    let second = tokio::spawn(async move { second.write_all(b"second").await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!second.is_finished());
    {
        let mut state = state.lock().unwrap();
        state.released = true;
        state.wake.take().unwrap().wake();
    }
    assert!(first.await.unwrap().is_err());
    assert!(second.await.unwrap().is_err());
    assert!(root.is_cancelled());
    runner.await.unwrap();
    assert!(failures.try_recv().is_ok());
    assert!(failures.try_recv().is_err());
    let bytes = state.lock().unwrap().bytes.clone();
    let mut reader = bytes.as_slice();
    assert_eq!(
        read_metadata(&mut reader)
            .await
            .unwrap()
            .unwrap()
            .session_id,
        1
    );
    assert_eq!(read_payload(&mut reader).await.unwrap(), b"first");
    assert!(
        reader.is_empty(),
        "failed physical writer must receive no sibling or terminal bytes"
    );
}
