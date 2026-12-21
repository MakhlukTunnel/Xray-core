use bytes::Bytes;
use std::time::Duration;

pub(super) struct Client {
    sender: h2::client::SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<()>,
    authority: String,
    deadline: tokio::time::Instant,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

fn status(code: u32, message: &str) -> String {
    let name = match code {
        1 => "Canceled",
        2 => "Unknown",
        3 => "InvalidArgument",
        4 => "DeadlineExceeded",
        5 => "NotFound",
        6 => "AlreadyExists",
        7 => "PermissionDenied",
        8 => "ResourceExhausted",
        9 => "FailedPrecondition",
        10 => "Aborted",
        11 => "OutOfRange",
        12 => "Unimplemented",
        13 => "Internal",
        14 => "Unavailable",
        15 => "DataLoss",
        16 => "Unauthenticated",
        _ => "Unknown",
    };
    format!("rpc error: code = {name} desc = {message}")
}

fn stream_error(error: h2::Error, fallback: u32, deadline: tokio::time::Instant) -> String {
    if error.is_remote()
        && error.is_reset()
        && let Some(reason) = error.reason()
    {
        // grpc-go internal/transport.http2ErrConvTab and handleRSTStream.
        let code = match u32::from(reason) {
            3 | 11 => 8,
            7 => 14,
            8 if tokio::time::Instant::now() >= deadline => 4,
            8 => 1,
            12 => 7,
            0..=13 => 13,
            _ => 2,
        };
        return status(
            code,
            &format!("stream terminated by RST_STREAM with error code: {reason:?}"),
        );
    }
    status(fallback, &error.to_string())
}

fn timeout_header(remaining: Duration) -> String {
    // gRPC permits at most eight digits and rounds up to the smallest unit
    // that fits. Match the baseline's nanosecond-to-hour selection.
    let nanos = remaining.as_nanos();
    for (scale, suffix) in [
        (1, 'n'),
        (1_000, 'u'),
        (1_000_000, 'm'),
        (1_000_000_000, 'S'),
        (60_000_000_000, 'M'),
        (3_600_000_000_000, 'H'),
    ] {
        let value = nanos.div_ceil(scale);
        if value <= 99_999_999 {
            return format!("{value}{suffix}");
        }
    }
    unreachable!("a Go duration fits in eight hours digits")
}

impl Client {
    pub async fn dial(server: &str, seconds: i64) -> Result<Self, String> {
        let nanos = seconds.wrapping_mul(1_000_000_000);
        let deadline = tokio::time::Instant::now() + Duration::from_nanos(nanos.max(0) as u64);
        let dial = async {
            if nanos <= 0 {
                return Err(());
            }
            loop {
                let target = server.strip_prefix("dns:///").unwrap_or(server);
                match tokio::net::TcpStream::connect(target).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        if let Ok((sender, connection)) = h2::client::Builder::new()
                            .initial_max_send_streams(0)
                            .handshake(stream)
                            .await
                        {
                            let driver = tokio::spawn(async move {
                                let _ = connection.await;
                            });
                            // Wait for the peer's initial SETTINGS before a
                            // blocking dial is considered established.
                            let mut client = Self {
                                sender,
                                driver,
                                authority: target.to_owned(),
                                deadline,
                            };
                            futures::future::poll_fn(|cx| client.sender.poll_ready(cx))
                                .await
                                .map_err(|_| ())?;
                            return Ok(client);
                        }
                    }
                    Err(_) => {}
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        tokio::time::timeout_at(deadline, dial)
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| format!("failed to dial {server}"))
    }

    pub async fn unary(
        &mut self,
        service: &str,
        method: &str,
        message: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let deadline = self.deadline;
        // timeout_at may poll a ready future once even after its deadline.
        // grpc-go checks the canceled context before starting the next RPC.
        if tokio::time::Instant::now() >= deadline {
            return Err(status(4, "context deadline exceeded"));
        }
        tokio::time::timeout_at(deadline, async {
            if message.len() > 4 * 1024 * 1024 {
                return Err(status(8, "request exceeds 4 MiB"));
            }
            futures::future::poll_fn(|cx| self.sender.poll_ready(cx))
                .await
                .map_err(|e| stream_error(e, 14, deadline))?;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let request = http::Request::builder()
                .method("POST")
                .uri(format!("http://{}/{service}/{method}", self.authority))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .header("user-agent", "xray-rs")
                .header("grpc-timeout", timeout_header(remaining))
                .body(())
                .map_err(|e| status(13, &e.to_string()))?;
            let (response, mut send) = self
                .sender
                .send_request(request, false)
                .map_err(|e| stream_error(e, 14, deadline))?;
            let mut data = Vec::with_capacity(message.len() + 5);
            data.push(0);
            data.extend_from_slice(&(message.len() as u32).to_be_bytes());
            data.extend_from_slice(&message);
            let mut data = Bytes::from(data);
            while !data.is_empty() {
                send.reserve_capacity(data.len());
                let capacity = futures::future::poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .ok_or_else(|| status(14, "request stream closed"))?
                    .map_err(|e| stream_error(e, 14, deadline))?;
                let size = capacity.min(data.len());
                if size == 0 {
                    continue;
                }
                let chunk = data.split_to(size);
                send.send_data(chunk, data.is_empty())
                    .map_err(|e| stream_error(e, 14, deadline))?;
            }
            let response = response.await.map_err(|e| stream_error(e, 14, deadline))?;
            if response.status() != 200 {
                return Err(status(
                    2,
                    &format!(
                        "unexpected HTTP status code received from server: {}",
                        response.status()
                    ),
                ));
            }
            let content = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if content != "application/grpc"
                && !content.starts_with("application/grpc+")
                && !content.starts_with("application/grpc;")
            {
                return Err(status(2, "unexpected content-type"));
            }
            let headers = response.headers().clone();
            let mut body = response.into_body();
            let mut data = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|e| stream_error(e, 13, deadline))?;
                if data.len() + chunk.len() > 4 * 1024 * 1024 + 5 {
                    return Err(status(8, "response exceeds 4 MiB"));
                }
                data.extend_from_slice(&chunk);
                body.flow_control()
                    .release_capacity(chunk.len())
                    .map_err(|e| stream_error(e, 13, deadline))?;
            }
            let trailers = body
                .trailers()
                .await
                .map_err(|e| stream_error(e, 13, deadline))?;
            let metadata = trailers.as_ref().unwrap_or(&headers);
            let code = metadata
                .get("grpc-status")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or_else(|| status(2, "missing grpc-status"))?;
            if code != 0 {
                let message = metadata
                    .get("grpc-message")
                    .map(|v| percent_decode(v.as_bytes()))
                    .unwrap_or_default();
                return Err(status(code, &message));
            }
            if data.len() < 5 || data[0] != 0 {
                return Err(status(13, "missing or compressed gRPC response"));
            }
            let length = u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize;
            if length + 5 != data.len() {
                return Err(status(13, "expected one complete unary response"));
            }
            Ok(data.split_off(5))
        })
        .await
        .unwrap_or_else(|_| Err(status(4, "context deadline exceeded")))
    }
}

fn percent_decode(value: &[u8]) -> String {
    let mut result = Vec::new();
    let mut index = 0;
    while index < value.len() {
        if value[index] == b'%' && index + 2 < value.len() {
            if let (Some(high), Some(low)) = (
                (value[index + 1] as char).to_digit(16),
                (value[index + 2] as char).to_digit(16),
            ) {
                result.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        result.push(value[index]);
        index += 1;
    }
    String::from_utf8_lossy(&result).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_timeout_unit_boundaries_and_upward_rounding() {
        // grpc-go internal/grpcutil.EncodeDuration unit boundaries. In
        // particular 100ms needs microseconds, not nine nanosecond digits.
        for (nanos, expected) in [
            (0, "0n"),
            (1, "1n"),
            (99_999_999, "99999999n"),
            (100_000_000, "100000u"),
            (100_000_001, "100001u"),
            (99_999_999_000, "99999999u"),
            (99_999_999_001, "100000m"),
            (99_999_999_000_000, "99999999m"),
            (99_999_999_000_001, "100000S"),
            (99_999_999_000_000_000, "99999999S"),
            (99_999_999_000_000_001, "1666667M"),
            (5_999_999_940_000_000_000, "99999999M"),
            (5_999_999_940_000_000_001, "1666667H"),
            (i64::MAX as u64, "2562048H"),
        ] {
            assert_eq!(timeout_header(Duration::from_nanos(nanos)), expected);
        }
    }
}
