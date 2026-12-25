#[cfg(test)]
mod tests {
    use super::super::impl_::PipeOption;
    use super::super::pipe::new_pipe;
    use crate::common::buf::Buffer;

    #[tokio::test]
    async fn test_pipe_read_write() {
        let (r, w) = new_pipe(PipeOption::new());
        let mut buf = Buffer::new();
        buf.write(b"test payload").unwrap();
        w.write_buffer(buf).await.unwrap();

        let read_mb = r.read_multi_buffer().await.unwrap();
        assert_eq!(read_mb.len(), 12);
        assert_eq!(read_mb.to_vec(), b"test payload");
    }
}

#[tokio::test]
async fn state_and_admission_match_actual_go_pipe_fixtures() {
    use crate::common::stream_ext::FutureExt;
    use crate::common::{buf::Buffer, errors::Error};
    use crate::transport::pipe::{PipeOption, new_pipe};
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../testing/interop/pipe/testdata/xray_pipe.json"
    ))
    .unwrap();
    for (index, case) in cases.iter().enumerate() {
        let (reader, writer) = new_pipe(PipeOption {
            limit: case["limit"].as_i64().unwrap() as i32,
            discard_overflow: case["discard"].as_bool().unwrap(),
        });
        for (action, expected) in case["actions"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["steps"].as_array().unwrap())
        {
            let mut data = String::new();
            let result = match action.as_str().unwrap() {
                "w0" => tokio::task::unconstrained(writer.write_buffer(Buffer::from_bytes(b"")))
                    .now_or_never(),
                "w2" => tokio::task::unconstrained(writer.write_buffer(Buffer::from_bytes(b"ab")))
                    .now_or_never(),
                "w5" => {
                    tokio::task::unconstrained(writer.write_buffer(Buffer::from_bytes(b"12345")))
                        .now_or_never()
                }
                "read" => tokio::task::unconstrained(reader.read_multi_buffer())
                    .now_or_never()
                    .map(|result| {
                        result.map(|mb| {
                            data = String::from_utf8(mb.to_vec()).unwrap();
                        })
                    }),
                "close" => Some(writer.close().await),
                "interrupt" => {
                    reader.interrupt().await;
                    Some(Ok(()))
                }
                _ => unreachable!(),
            };
            let label = match result {
                None => "wait",
                Some(Ok(())) => "ok",
                Some(Err(Error::Closed)) => "closed",
                Some(Err(Error::Eof)) => "eof",
                Some(Err(error)) => panic!("{index}: {error}"),
            };
            assert_eq!(
                label,
                expected["result"].as_str().unwrap(),
                "case {index}: {action} in {}",
                case["actions"]
            );
            assert_eq!(data, expected["data"].as_str().unwrap(), "case {index}");
            assert_eq!(
                writer.len().await,
                expected["bytes"].as_u64().unwrap() as usize,
                "case {index}"
            );
            let state = reader.pipe.inner.lock().await.state as u8;
            assert_eq!(
                state,
                expected["state"].as_u64().unwrap() as u8,
                "case {index}"
            );
        }
    }
}

#[tokio::test]
async fn zero_limit_and_close_wake_all_blocked_writers_without_lost_signals() {
    use crate::{
        common::{buf::Buffer, errors::Error},
        transport::pipe::{new_with_options, with_size_limit},
    };
    use std::time::Duration;
    let (reader, writer) = new_with_options(vec![with_size_limit(0)]);
    writer
        .write_buffer(Buffer::from_bytes(b"first"))
        .await
        .unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let writer = writer.clone();
        tasks.spawn(async move { writer.write_buffer(Buffer::from_bytes(b"next")).await });
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(tasks.try_join_next().is_none());
    assert_eq!(reader.read_multi_buffer().await.unwrap().to_vec(), b"first");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if writer.len().await > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    writer.close().await.unwrap();
    let mut accepted = 0;
    let mut closed = 0;
    while let Some(result) = tokio::time::timeout(Duration::from_secs(2), tasks.join_next())
        .await
        .unwrap()
    {
        match result.unwrap() {
            Ok(()) => accepted += 1,
            Err(Error::Closed) => closed += 1,
            result => panic!("{result:?}"),
        }
    }
    assert_eq!((accepted, closed), (1, 63));
    assert_eq!(reader.read_multi_buffer().await.unwrap().to_vec(), b"next");
    assert!(matches!(reader.read_multi_buffer().await, Err(Error::Eof)));
}

#[tokio::test(start_paused = true)]
async fn error_slot_is_bounded_data_precedes_error_and_timeout_reader_preserves_it() {
    use crate::common::stream_ext::FutureExt;
    use crate::{
        common::{buf::Buffer, errors::Error},
        transport::pipe::new_with_options,
    };
    let (reader, writer) = new_with_options(vec![]);
    reader.return_an_error(Error::Message("first".into())).await;
    let second = reader.return_an_error(Error::Message("second".into()));
    tokio::pin!(second);
    assert!(second.as_mut().now_or_never().is_none());
    writer
        .write_buffer(Buffer::from_bytes(b"data first"))
        .await
        .unwrap();
    assert_eq!(
        reader.read_multi_buffer().await.unwrap().to_vec(),
        b"data first"
    );
    assert!(matches!(
        reader
            .read_multi_buffer_timeout(std::time::Duration::from_millis(1))
            .await,
        Err(Error::Timeout)
    ));
    assert_eq!(reader.recover().await.unwrap().to_string(), "first");
    second.await;
    assert_eq!(
        reader.read_multi_buffer().await.unwrap_err().to_string(),
        "second"
    );
    assert!(reader.recover().await.is_none());
    writer.close().await.unwrap();
    reader.interrupt().await;
    assert!(matches!(reader.read_multi_buffer().await, Err(Error::Eof)));
}

#[tokio::test]
async fn concurrent_zero_limit_writers_and_reader_deliver_all_frames_then_eof() {
    use crate::{
        common::{buf::Buffer, errors::Error},
        transport::pipe::{new_with_options, with_size_limit},
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (reader, writer) = new_with_options(vec![with_size_limit(0)]);
        let reading = tokio::spawn(async move {
            let mut counts = [0usize; 8];
            loop {
                match reader.read_multi_buffer().await {
                    Ok(batch) => {
                        for value in batch.to_vec() {
                            counts[value as usize] += 1;
                        }
                    }
                    Err(Error::Eof) => break,
                    Err(error) => panic!("{error}"),
                }
            }
            counts
        });
        let mut tasks = tokio::task::JoinSet::new();
        for id in 0u8..8 {
            let writer = writer.clone();
            tasks.spawn(async move {
                for _ in 0..128 {
                    writer
                        .write_buffer(Buffer::from_bytes(&[id; 32]))
                        .await
                        .unwrap();
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        writer.close().await.unwrap();
        assert_eq!(reading.await.unwrap(), [4096; 8]);
    })
    .await
    .expect("pipe lost a wakeup while draining concurrent writers");
}

#[tokio::test]
async fn close_and_interrupt_wake_all_readers_and_cancelled_waiter_does_not_steal_data() {
    use crate::{
        common::{buf::Buffer, errors::Error},
        transport::pipe::{new_with_options, with_size_limit},
    };
    for interrupt in [false, true] {
        let (reader, writer) = new_with_options(vec![with_size_limit(0)]);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let reader = reader.clone();
            tasks.spawn(async move { reader.read_multi_buffer().await });
        }
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        if interrupt {
            writer.interrupt().await;
        } else {
            writer.close().await.unwrap();
        }
        while let Some(result) =
            tokio::time::timeout(std::time::Duration::from_secs(2), tasks.join_next())
                .await
                .unwrap()
        {
            let result = result.unwrap();
            assert!(if interrupt {
                matches!(result, Err(Error::Closed))
            } else {
                matches!(result, Err(Error::Eof))
            });
        }
    }
    let (reader, writer) = new_with_options(vec![with_size_limit(0)]);
    let cancelled = reader.clone();
    let pending = tokio::spawn(async move { cancelled.read_multi_buffer().await });
    tokio::task::yield_now().await;
    pending.abort();
    assert!(pending.await.is_err());
    writer
        .write_buffer(Buffer::from_bytes(b"after cancellation"))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.read_multi_buffer()
        )
        .await
        .unwrap()
        .unwrap()
        .to_vec(),
        b"after cancellation"
    );
}
