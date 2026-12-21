use crate::app::stats::TrafficCounters;
use crate::common::signal::{ActivityTimer, cancel_after_inactivity};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

pub(super) struct TempUdpConn {
    socket: UdpSocket,
    expected: SocketAddr,
    empty_reads: u8,
    timer: Arc<ActivityTimer>,
    counters: TrafficCounters,
}

impl TempUdpConn {
    pub(super) fn new(
        socket: UdpSocket,
        expected_ip: IpAddr,
        expected_port: u16,
        timeout: Duration,
        stopped: CancellationToken,
        counters: TrafficCounters,
    ) -> Self {
        Self {
            socket,
            expected: SocketAddr::new(expected_ip, expected_port),
            empty_reads: 0,
            timer: cancel_after_inactivity(move || stopped.cancel(), timeout),
            counters,
        }
    }

    pub(super) async fn read(&mut self, datagram: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        while self.empty_reads < 64 {
            let size = loop {
                let (size, source) = self.socket.recv_from(datagram).await?;
                if source.ip() == self.expected.ip()
                    && (self.expected.port() == 0 || source.port() == self.expected.port())
                {
                    self.expected = source;
                    break size;
                }
            };
            self.timer.update();
            if let Some(counter) = &self.counters.uplink {
                counter.add(size as i64);
            }
            if size != 0 {
                self.empty_reads = 0;
                return Ok((size, self.expected));
            }
            self.empty_reads += 1;
        }
        Err(io::Error::other("too many empty SOCKS UDP datagrams"))
    }

    pub(super) async fn write(&self, frame: &[u8]) -> io::Result<()> {
        // Xray refreshes this timer before calling PacketConn.WriteTo, even if
        // the socket write later fails.
        self.timer.update();
        let size = self.socket.send_to(frame, self.expected).await?;
        if let Some(counter) = &self.counters.downlink {
            counter.add(size as i64);
        }
        Ok(())
    }
}

impl Drop for TempUdpConn {
    fn drop(&mut self) {
        self.timer.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::TempUdpConn;
    use crate::app::stats::TrafficCounters;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    async fn failed_reply_write_still_refreshes_association_idle_timeout() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stopped = CancellationToken::new();
        let connection = TempUdpConn::new(
            socket,
            "::1".parse().unwrap(),
            1,
            Duration::from_secs(2),
            stopped.clone(),
            TrafficCounters::default(),
        );

        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(connection.write(b"response").await.is_err());
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        assert!(
            !stopped.is_cancelled(),
            "failed writes refresh the Go SOCKS UDP inactivity timer"
        );
    }
}
