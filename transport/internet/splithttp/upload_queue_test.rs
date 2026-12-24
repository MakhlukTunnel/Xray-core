#[cfg(test)]
mod tests {
    use super::super::upload_queue::UploadQueue;

    #[tokio::test]
    async fn test_upload_queue_reordering() {
        let queue = UploadQueue::new(16);

        queue.push(b"world!".to_vec(), 2).await.unwrap();
        queue.push(b"hello ".to_vec(), 0).await.unwrap();
        queue.push(b"beautiful ".to_vec(), 1).await.unwrap();

        let mut read_buf = vec![0u8; 32];
        let mut got = Vec::new();
        for expected in [b"hello ".as_slice(), b"beautiful ", b"world!"] {
            let n = queue.read(&mut read_buf).await.unwrap();
            assert_eq!(&read_buf[..n], expected);
            got.extend_from_slice(&read_buf[..n]);
        }
        assert_eq!(got, b"hello beautiful world!");
    }

    #[tokio::test]
    async fn test_upload_queue_partial_read() {
        let queue = UploadQueue::new(8);
        queue.push(b"0123456789".to_vec(), 0).await.unwrap();

        let mut chunk1 = [0u8; 4];
        let n1 = queue.read(&mut chunk1).await.unwrap();
        assert_eq!(n1, 4);
        assert_eq!(&chunk1, b"0123");

        let mut chunk2 = [0u8; 6];
        let n2 = queue.read(&mut chunk2).await.unwrap();
        assert_eq!(n2, 6);
        assert_eq!(&chunk2, b"456789");
    }
}

#[tokio::test]
#[ignore = "requires primary read-only Go upload queue"]
async fn independent_go_upload_queue_traces_blocking_and_close() {
    use super::upload_queue::UploadQueue;
    use serde_json::{Value, json};
    use std::time::Duration;
    let cases = json!([
        {"capacity":8,"actions":[{"op":"push","seq":2,"data":"world"},{"op":"push","seq":0,"data":"hello"},{"op":"push","seq":1,"data":"-"},{"op":"read","size":32},{"op":"read","size":32},{"op":"read","size":32}]},
        {"capacity":8,"actions":[{"op":"push","seq":0,"data":"abcdef"},{"op":"read","size":2},{"op":"read","size":0},{"op":"read","size":10}]},
        {"capacity":8,"actions":[{"op":"push","seq":0,"data":"x"},{"op":"push","seq":0,"data":"duplicate"},{"op":"read","size":10},{"op":"read","size":10}]},
        {"capacity":8,"actions":[{"op":"push","seq":0,"data":""},{"op":"push","seq":1,"data":"next"},{"op":"read","size":10},{"op":"read","size":10}]},
        {"capacity":8,"actions":[{"op":"start-read","size":10},{"op":"pending"},{"op":"push","seq":1,"data":"second"},{"op":"pending"},{"op":"push","seq":0,"data":"first"},{"op":"finish"},{"op":"read","size":10}]},
        {"capacity":1,"actions":[{"op":"push","seq":0,"data":"first"},{"op":"start-push","seq":1,"data":"second"},{"op":"pending"},{"op":"read","size":10},{"op":"finish"},{"op":"read","size":10}]},
        {"capacity":1,"actions":[{"op":"push","seq":0,"data":"first"},{"op":"start-push","seq":1,"data":"second"},{"op":"pending"},{"op":"close"},{"op":"finish"},{"op":"read","size":10}]},
        {"capacity":8,"actions":[{"op":"start-read","size":10},{"op":"pending"},{"op":"close"},{"op":"finish"}]},
        {"capacity":8,"actions":[{"op":"push","seq":0,"data":"discard"},{"op":"close"},{"op":"read","size":10},{"op":"push","seq":1,"data":"rejected"}]},
        {"capacity":1,"actions":[{"op":"push","seq":1,"data":"gap"},{"op":"start-read","size":10},{"op":"pending"},{"op":"push","seq":2,"data":"two"},{"op":"pending"},{"op":"push","seq":3,"data":"three"},{"op":"finish"}]},
        {"capacity":0,"actions":[{"op":"start-push","seq":0,"data":"unbuffered"},{"op":"pending"},{"op":"read","size":32},{"op":"finish"}]}
    ]);
    let dir = std::env::temp_dir().join(format!(
        "xray-inc52-queue-{}",
        crate::common::uuid::Uuid::new_v4()
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("cases.json");
    std::fs::write(&path, serde_json::to_vec(&cases).unwrap()).unwrap();
    let exe = dir.join("peer");
    let output = tokio::process::Command::new("go")
        .args(["build", "-mod=readonly", "-o"])
        .arg(&exe)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/transport/internet/splithttp/testdata/queue.go"
        ))
        .current_dir("/root/Xray-core")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = tokio::process::Command::new(&exe)
        .arg(&path)
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected: Vec<Vec<Value>> = serde_json::from_slice(&output.stdout).unwrap();
    for (index, case) in cases.as_array().unwrap().iter().enumerate() {
        let queue = UploadQueue::new(case["capacity"].as_u64().unwrap() as usize);
        let mut running = None;
        let mut observations = Vec::new();
        for action in case["actions"].as_array().unwrap() {
            let op = action["op"].as_str().unwrap();
            let q = queue.clone();
            let action = action.clone();
            let read_action = action.clone();
            let read = async move {
                let action = read_action;
                let mut b = vec![0; action["size"].as_u64().unwrap_or(0) as usize];
                let before = q.is_closed().await;
                match q.read(&mut b).await {
                    Ok(n) => {
                        if n > 0 {
                            json!({"data":String::from_utf8(b[..n].to_vec()).unwrap()})
                        } else if before || q.is_closed().await {
                            json!({"error":"eof"})
                        } else {
                            json!({})
                        }
                    }
                    Err(crate::common::errors::Error::Eof) => json!({"error":"eof"}),
                    Err(_) => json!({"error":"error"}),
                }
            };
            let q = queue.clone();
            let a = action.clone();
            let push = async move {
                match q
                    .push(
                        a["data"].as_str().unwrap_or("").as_bytes().to_vec(),
                        a["seq"].as_u64().unwrap_or(0),
                    )
                    .await
                {
                    Ok(()) => json!({}),
                    Err(crate::common::errors::Error::Eof) => json!({"error":"eof"}),
                    Err(_) => json!({"error":"error"}),
                }
            };
            match op {
                "push" => observations.push(push.await),
                "read" => observations.push(
                    tokio::time::timeout(Duration::from_secs(1), read)
                        .await
                        .unwrap(),
                ),
                "close" => {
                    queue.close().await;
                    observations.push(json!({}));
                }
                "start-read" => running = Some(tokio::spawn(read)),
                "start-push" => running = Some(tokio::spawn(push)),
                "pending" => {
                    assert!(
                        tokio::time::timeout(Duration::from_millis(20), running.as_mut().unwrap())
                            .await
                            .is_err(),
                        "case {index}"
                    );
                    observations.push(json!({"pending":true}));
                }
                "finish" => observations.push(
                    tokio::time::timeout(Duration::from_secs(1), running.take().unwrap())
                        .await
                        .unwrap()
                        .unwrap(),
                ),
                _ => unreachable!(),
            }
        }
        assert_eq!(observations, expected[index], "case {index} {case}");
        queue.close().await;
    }
    eprintln!("Go/Rust upload queue traces passed: {}", expected.len());
    std::fs::remove_dir_all(dir).unwrap();
}
