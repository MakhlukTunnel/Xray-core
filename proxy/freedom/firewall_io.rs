use super::firewall::Firewall;
use crate::common::{
    errors::{Error, Result},
    net::{BoxStream, PacketConn},
};
use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

// A blocked outbound still accepts the inbound link. Reading is drained while
// the peer sees the configured reply and then EOF, just like Handler.blackhole.
pub(super) fn blackhole_stream(rule: Firewall) -> BoxStream {
    let (peer, mut drain) = tokio::io::duplex(16 * 1024);
    tokio::spawn(async move {
        let delay = rule.block_duration();
        if !rule.reply.is_empty() {
            let _ = drain.write_all(&rule.reply).await;
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        let _ =
            tokio::time::timeout(delay, tokio::io::copy(&mut drain, &mut tokio::io::sink())).await;
        let _ = drain.shutdown().await;
    });
    Box::pin(peer)
}

pub(super) struct BlackholePacket {
    reply: tokio::sync::Mutex<Option<Vec<u8>>>,
    stopped: CancellationToken,
}
impl BlackholePacket {
    pub fn new(rule: Firewall) -> Self {
        let stopped = CancellationToken::new();
        let finished = stopped.clone();
        let delay = rule.block_duration();
        let hold = if rule.reply.is_empty() {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::from_secs(1)
        };
        let deadline = tokio::time::Instant::now() + hold + delay;
        tokio::spawn(async move {
            tokio::select! { _=finished.cancelled()=>{}, _=tokio::time::sleep_until(deadline)=>finished.cancel() }
        });
        Self {
            reply: tokio::sync::Mutex::new(if rule.reply.is_empty() {
                None
            } else {
                Some(rule.reply)
            }),
            stopped,
        }
    }
}
#[async_trait]
impl PacketConn for BlackholePacket {
    async fn send(&self, _: &[u8]) -> Result<()> {
        if self.stopped.is_cancelled() {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    async fn send_to(&self, payload: &[u8], _: &crate::common::net::Destination) -> Result<()> {
        self.send(payload).await
    }
    async fn recv(&self) -> Result<Vec<u8>> {
        if let Some(reply) = self.reply.lock().await.take() {
            return Ok(reply);
        }
        self.stopped.cancelled().await;
        Err(Error::Closed)
    }
    fn close(&self) {
        self.stopped.cancel();
    }
}
impl Drop for BlackholePacket {
    fn drop(&mut self) {
        self.stopped.cancel();
    }
}
