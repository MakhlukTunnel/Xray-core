use super::{config::SplitHttpConfig, hub::SplitHttpHub};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

#[tokio::test]
#[ignore = "requires primary read-only Go XHTTP listener and independent HTTP/1+HTTP/2 observer"]
async fn independent_go_stream_up_padding_and_response_close() {
    tokio::time::timeout(Duration::from_secs(120), compare_servers())
        .await
        .expect("stream-up Go comparison timed out");
}

async fn compare_servers() {
    let dir = std::env::temp_dir().join(format!(
        "xray-inc57-stream-{}",
        crate::common::uuid::Uuid::new_v4()
    ));
    std::fs::create_dir(&dir).unwrap();
    let exe = dir.join("peer");
    let output = tokio::process::Command::new("go")
        .args(["build", "-mod=readonly", "-o"])
        .arg(&exe)
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("transport/internet/splithttp/testdata/stream_up.go"),
        )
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
    let mut tasks = tokio::task::JoinSet::new();
    for version in [1, 2] {
        for variant in [
            "legacy-referer",
            "legacy-query",
            "obfs-query",
            "obfs-header",
            "obfs-cookie",
            "disabled",
            "zero-default",
        ] {
            let mut cfg = json!({"path":"/stream", "mode":"stream-up", "xPaddingBytes":128,"scStreamUpServerSecs":1});
            let padding = "X".repeat(128);
            let mut headers = json!({});
            let mut query = format!("x_padding={padding}");
            match variant {
                "legacy-referer" | "disabled" | "zero-default" => {
                    headers["Referer"] = json!(format!("http://fixture/?x_padding={padding}"));
                    if variant == "disabled" {
                        cfg["scStreamUpServerSecs"] = json!(-1);
                    }
                    if variant == "zero-default" {
                        cfg["scStreamUpServerSecs"] = json!(0);
                    }
                }
                "obfs-query" | "obfs-header" | "obfs-cookie" => {
                    cfg["xPaddingObfsMode"] = json!(true);
                    let placement = variant.strip_prefix("obfs-").unwrap();
                    cfg["xPaddingPlacement"] = json!(placement);
                    match placement {
                        "header" => {
                            headers["X-Padding"] = json!(padding);
                            query.clear();
                        }
                        "cookie" => {
                            headers["Cookie"] = json!(format!("x_padding={padding}"));
                            query.clear();
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            let expected_padding = matches!(
                variant,
                "legacy-referer" | "obfs-query" | "obfs-header" | "obfs-cookie"
            );
            let case = json!({"settings":cfg,"headers":headers,"query":query,"version":version,"padding":expected_padding});
            let path = dir.join(format!("{version}-{variant}.json"));
            std::fs::write(&path, serde_json::to_vec(&case).unwrap()).unwrap();
            let exe = exe.clone();
            tasks.spawn(async move {
                let hub = SplitHttpHub::listen(
                    "127.0.0.1:0".parse().unwrap(),
                    serde_json::from_value::<SplitHttpConfig>(cfg).unwrap(),
                )
                .await
                .unwrap();
                let address = hub.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    while let Ok((mut conn, _)) = hub.accept().await {
                        tokio::spawn(async move {
                            let (mut read, mut write) = tokio::io::split(&mut conn);
                            let _ = tokio::io::copy(&mut read, &mut write).await;
                        });
                    }
                });
                let mut observations = Vec::new();
                for target in [None, Some(address.to_string())] {
                    let mut command = tokio::process::Command::new(&exe);
                    command.arg(&path).kill_on_drop(true);
                    if let Some(target) = target {
                        command.arg(target);
                    }
                    let output = command.output().await.unwrap();
                    assert!(
                        output.status.success(),
                        "{version}/{variant}: {}\n{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                    let observation: Value = serde_json::from_slice(&output.stdout).unwrap();
                    assert_eq!(
                        observation["bytes"],
                        json!(if expected_padding { 256 } else { 0 }),
                        "{version}/{variant}"
                    );
                    assert_eq!(observation["status"], 200);
                    assert_eq!(observation["version"], version);
                    assert_eq!(observation["eof"], true);
                    assert_eq!(observation["sse"], false);
                    observations.push(observation);
                }
                server.abort();
                let _ = server.await;
                assert_eq!(observations[0], observations[1], "{version}/{variant}");
            });
        }
    }
    let mut count = 0;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
        count += 1;
    }
    assert_eq!(count, 14);
    eprintln!(
        "Go/Rust stream-up padding, response headers and download-close scenarios passed: {count} per server"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(start_paused = true)]
async fn stream_up_interval_is_sampled_once_and_close_preempts_next_tick() {
    use crate::common::http_body::BodyExt;
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;
    let cfg: SplitHttpConfig = serde_json::from_value(json!({
        "xPaddingBytes":128,"scStreamUpServerSecs":"1-4"
    }))
    .unwrap();
    let stop = CancellationToken::new();
    let mut body = super::stream_up::body(&cfg, true, stop.clone());
    let start = Instant::now();
    assert_eq!(
        body.frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
            .len(),
        128
    );
    let interval = start.elapsed();
    assert!((Duration::from_secs(1)..Duration::from_secs(4)).contains(&interval));
    for _ in 0..8 {
        let start = Instant::now();
        assert_eq!(
            body.frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap()
                .len(),
            128
        );
        assert_eq!(start.elapsed(), interval);
    }
    stop.cancel();
    assert!(body.frame().await.is_none());
}
