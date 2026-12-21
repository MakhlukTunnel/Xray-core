use super::input;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn input_queue_matches_native_go_soft_limit_and_terminal_traces() {
    let traces: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testing/interop/vless-multiplex/testdata/xray_input.json"
    ))
    .unwrap();
    for trace in traces.as_array().unwrap() {
        let (sender, mut reader) = input::channel(trace["limit"].as_i64().unwrap() as i32);
        let (done, mut results_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut results = Vec::<String>::new();
        let mut tasks = Vec::new();
        for event in trace["events"].as_array().unwrap() {
            match event["op"].as_str().unwrap() {
                "offer" => {
                    let sender = sender.clone();
                    let done = done.clone();
                    let data = event["data"].as_str().unwrap().as_bytes().to_vec();
                    tasks.push(tokio::spawn(async move {
                        let result = sender.send(data).await;
                        done.send(if result.is_ok() { "ok" } else { "closed" }.to_owned())
                            .unwrap();
                    }));
                }
                "seal" => sender.seal(),
                "interrupt" => sender.interrupt(),
                "read" => {
                    let mut data = [0; 128];
                    let (read, error) = match reader.read(&mut data).await {
                        Ok(0) => (String::new(), "eof"),
                        Ok(n) => (String::from_utf8(data[..n].to_vec()).unwrap(), "ok"),
                        Err(error) => {
                            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
                            (String::new(), "closed")
                        }
                    };
                    assert_eq!(
                        read,
                        event["read"].as_str().unwrap_or_default(),
                        "{} {event}",
                        trace["name"]
                    );
                    assert_eq!(
                        error,
                        event["error"].as_str().unwrap(),
                        "{} {event}",
                        trace["name"]
                    );
                }
                op => panic!("unknown input operation {op}"),
            }
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            while let Ok(result) = results_rx.try_recv() {
                results.push(result);
            }
            assert_eq!(
                serde_json::to_value(&results).unwrap(),
                event["results"],
                "{} {event}",
                trace["name"]
            );
            assert_eq!(
                sender.queued() as u64,
                event["queued"].as_u64().unwrap(),
                "{} {event}",
                trace["name"]
            );
        }
        for task in tasks {
            task.await.unwrap();
        }
    }
}

#[tokio::test]
async fn partial_byte_read_releases_the_whole_native_queue_before_consuming_claimed_data() {
    let (sender, mut reader) = input::channel(0);
    sender.send(b"first".to_vec()).await.unwrap();
    let pending = tokio::spawn({
        let sender = sender.clone();
        async move { sender.send(b"next".to_vec()).await }
    });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!pending.is_finished());
    let mut first = [0; 1];
    reader.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"f");
    pending.await.unwrap().unwrap();
    assert_eq!(sender.queued(), 4);
    sender.seal();
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"irstnext");
}
