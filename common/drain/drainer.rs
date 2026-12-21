use super::drain::{Drainer, drain_read_n};
use crate::common::dice::{DeterministicDice, roll};
use crate::common::errors::{Error, Result};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub struct BehaviorSeedLimitedDrainer {
    pub drain_size: usize,
}

impl BehaviorSeedLimitedDrainer {
    pub fn new(
        behavior_seed: i64,
        drain_foundation: usize,
        max_base_drain_size: usize,
        max_rand_drain: usize,
    ) -> Self {
        let mut rng = DeterministicDice::new(behavior_seed);
        let (base, rmax) = (rng.roll(max_base_drain_size), rng.roll(max_rand_drain) + 1);
        Self {
            drain_size: drain_foundation + base + roll(rmax),
        }
    }
    pub fn acknowledge_receive(&mut self, size: usize) {
        if size >= self.drain_size {
            self.drain_size = 0;
        } else {
            self.drain_size -= size;
        }
    }
    pub async fn drain<R: AsyncRead + Unpin>(&self, reader: &mut R) -> Result<()> {
        let mut remaining = self.drain_size;
        if remaining == 0 {
            return Ok(());
        }
        let mut buf = vec![0u8; remaining.min(8192)];
        while remaining > 0 {
            let n = remaining.min(buf.len());
            match reader.read_exact(&mut buf[..n]).await {
                Ok(_) => remaining -= n,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(Error::Io(e)),
            }
        }
        Ok(())
    }
}

impl Drainer for BehaviorSeedLimitedDrainer {
    fn acknowledge_receive(&mut self, size: usize) {
        self.acknowledge_receive(size);
    }
}

pub struct NopDrainer;

impl Drainer for NopDrainer {
    fn acknowledge_receive(&mut self, _size: usize) {}
}

impl NopDrainer {
    pub fn new() -> Self {
        Self
    }
    pub async fn drain<R: AsyncRead + Unpin>(&self, _reader: &mut R) -> Result<()> {
        Ok(())
    }
}

impl Default for NopDrainer {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn with_error<D: Drainer, R: AsyncRead + Unpin>(
    drainer: &mut D,
    reader: &mut R,
    err: Error,
) -> Error {
    let _ = drain_read_n(reader, 1024).await;
    drainer.acknowledge_receive(0);
    err
}
