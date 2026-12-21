use crate::common::buf::Buffer;
use crate::common::errors::{Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub struct DnsTcpReader;

impl DnsTcpReader {
    pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Buffer> {
        let high = reader.read_u8().await.map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::Eof
            } else {
                Error::Io(error)
            }
        })?;
        let low = reader.read_u8().await?;
        let size = usize::from(u16::from_be_bytes([high, low]));
        if size > crate::common::buf::buffer::DEFAULT_BUFFER_SIZE {
            return Err(Error::Message(format!(
                "common/protocol/dns: message size too large: {size}"
            )));
        }
        let mut data = vec![0u8; size];
        let mut offset = 0;
        while offset < size {
            let read = reader.read(&mut data[offset..]).await?;
            if read == 0 {
                return Err(if offset == 0 {
                    Error::Eof
                } else {
                    Error::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
                });
            }
            offset += read;
        }
        Ok(Buffer::from_bytes(&data))
    }
}

pub struct DnsTcpWriter;

impl DnsTcpWriter {
    pub async fn write_message<W: AsyncWrite + Unpin>(writer: &mut W, buf: &Buffer) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let len = buf.len() as u16;
        writer.write_u16(len).await.map_err(Error::Io)?;
        writer.write_all(buf.as_slice()).await.map_err(Error::Io)?;
        Ok(())
    }
}
