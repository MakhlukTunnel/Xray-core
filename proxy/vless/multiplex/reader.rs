use crate::common::errors::Result;
use tokio::io::{AsyncRead, AsyncReadExt};

const STREAM_CHUNK_SIZE: usize = 8 * 1024;

/// A single TCP DATA payload. Its declared length bounds every read, while
/// available bytes are published without waiting for the rest of the frame.
/// UDP packets need a separate whole-packet decoder and are not handled here.
pub(super) struct StreamPayload<'a, R> {
    reader: &'a mut R,
    remaining: usize,
}

impl<'a, R: AsyncRead + Unpin> StreamPayload<'a, R> {
    pub(super) async fn read_from(reader: &'a mut R) -> Result<Self> {
        let remaining = reader.read_u16().await? as usize;
        Ok(Self { reader, remaining })
    }

    pub(super) async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let capacity = self.remaining.min(STREAM_CHUNK_SIZE);
        // One read: available bytes are published immediately,
        // never wait for the rest of the frame.
        let mut chunk = vec![0u8; capacity];
        let length = self.reader.read(&mut chunk).await?;
        chunk.truncate(length);
        if length == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "VLESS multiplex TCP DATA ended before its declared length",
            )
            .into());
        }
        self.remaining -= length;
        Ok(Some(chunk))
    }

    pub(super) async fn discard(mut self) -> Result<()> {
        while self.read_chunk().await?.is_some() {}
        Ok(())
    }
}
