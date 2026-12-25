//! Stream-up response stays open with the session, with optional periodic padding.
use super::{config::SplitHttpConfig, http::Body};
use crate::common::http_body::{BodyExt, StreamBody};
use bytes::Bytes;
use hyper::body::Frame;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub(super) fn body(cfg: &SplitHttpConfig, marked: bool, stop: CancellationToken) -> Body {
    let range = cfg.get_normalized_sc_stream_up_server_secs();
    // Go samples Periodic.Interval once, and skips Periodic entirely for a
    // nonpositive upper bound or an unmarked legacy request.
    let interval =
        (marked && range.to > 0).then(|| Duration::from_secs(range.rand().max(0) as u64));
    let padding = cfg.padding_range();
    let stream = crate::common::stream_ext::unfold(
        (stop, interval),
        move |(stop, interval)| async move {
            tokio::select! {
                biased;
                _ = stop.cancelled() => None,
                _ = async {
                    match interval {
                        Some(interval) => tokio::time::sleep(interval).await,
                        None => std::future::pending().await,
                    }
                } => Some((Ok::<_, std::io::Error>(Frame::data(Bytes::from("X".repeat(padding.rand() as usize)))), (stop, interval))),
            }
        },
    );
    // No detached periodic task: dropping the HTTP body also drops its timer.
    StreamBody::new(Box::pin(stream)).boxed()
}
