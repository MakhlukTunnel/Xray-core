//! Duplex adapters that translate VMess body records to an ordinary stream.
use super::encoding::RequestHeader;
use super::records::Records;
use crate::common::net::BoxStream;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex, split};

fn response_keys(header: &RequestHeader) -> ([u8; 16], [u8; 16]) {
    use sha2::{Digest, Sha256};
    let key: [u8; 16] = Sha256::digest(header.request_body_key)[..16]
        .try_into()
        .unwrap();
    let iv: [u8; 16] = Sha256::digest(header.request_body_iv)[..16]
        .try_into()
        .unwrap();
    (key, iv)
}
fn header_aead(
    key: &[u8; 16],
    iv: &[u8; 16],
    key_salt: &[u8],
    iv_salt: &[u8],
) -> (Aes128Gcm, [u8; 12]) {
    let k = crate::proxy::vmess::aead::kdf::kdf(key, &[key_salt]);
    let n = crate::proxy::vmess::aead::kdf::kdf(iv, &[iv_salt]);
    (
        Aes128Gcm::new_from_slice(&k[..16]).unwrap(),
        n[..12].try_into().unwrap(),
    )
}
async fn write_response_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &RequestHeader,
) -> std::io::Result<()> {
    let (key, iv) = response_keys(header);
    let plain = [header.response_header_byte, 0, 0, 0];
    let (cipher_len, nonce_len) = header_aead(
        &key,
        &iv,
        b"AEAD Resp Header Len Key",
        b"AEAD Resp Header Len IV",
    );
    let length = cipher_len
        .encrypt(
            &Nonce::try_from(nonce_len.as_slice()).expect("12-byte nonce"),
            (plain.len() as u16).to_be_bytes().as_slice(),
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VMess response header length encryption failed",
            )
        })?;
    let (cipher_payload, nonce_payload) =
        header_aead(&key, &iv, b"AEAD Resp Header Key", b"AEAD Resp Header IV");
    let payload = cipher_payload
        .encrypt(
            &Nonce::try_from(nonce_payload.as_slice()).expect("12-byte nonce"),
            &plain[..],
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VMess response header encryption failed",
            )
        })?;
    writer.write_all(&length).await?;
    writer.write_all(&payload).await?;
    writer.flush().await
}
async fn read_response_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    header: &RequestHeader,
) -> std::io::Result<()> {
    let (key, iv) = response_keys(header);
    let mut length = [0u8; 18];
    reader.read_exact(&mut length).await?;
    let (cipher_len, nonce_len) = header_aead(
        &key,
        &iv,
        b"AEAD Resp Header Len Key",
        b"AEAD Resp Header Len IV",
    );
    let plain_len = cipher_len
        .decrypt(
            &Nonce::try_from(nonce_len.as_slice()).expect("12-byte nonce"),
            &length[..],
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VMess response header length authentication failed",
            )
        })?;
    let len = u16::from_be_bytes(plain_len.try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "VMess response header length invalid",
        )
    })?) as usize;
    if !(4..=259).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "VMess response header length out of range",
        ));
    }
    let mut encrypted = vec![0u8; len + 16];
    reader.read_exact(&mut encrypted).await?;
    let (cipher, nonce) = header_aead(&key, &iv, b"AEAD Resp Header Key", b"AEAD Resp Header IV");
    let plain = cipher
        .decrypt(
            &Nonce::try_from(nonce.as_slice()).expect("12-byte nonce"),
            &encrypted[..],
        )
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VMess response header authentication failed",
            )
        })?;
    if plain.len() < 4 || plain[0] != header.response_header_byte {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "VMess response marker mismatch",
        ));
    }
    Ok(())
}

pub(crate) fn wrap_client<S>(inner: S, header: RequestHeader) -> BoxStream
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    wrap(inner, header, false)
}
pub(crate) fn wrap_server<S>(inner: S, header: RequestHeader) -> BoxStream
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    wrap(inner, header, true)
}
fn wrap<S>(inner: S, header: RequestHeader, server: bool) -> BoxStream
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    // Plain UDP: one body record is one datagram (Go chunk reader/
    // writer over the dispatch link). A byte-stream duplex would
    // coalesce or split datagrams, so packets cross channels instead.
    if header.command == crate::common::protocol::RequestCommand::Udp {
        return wrap_packets(inner, header, server);
    }
    let (app, peer) = duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut app_read, mut app_write) = split(peer);
        let (mut wire_read, mut wire_write) = split(inner);
        let result: std::io::Result<()> = async {
            let (response_key, response_iv) = response_keys(&header);
            let mut request_records = Records::new(
                &header.request_body_key,
                &header.request_body_iv,
                header.security,
                header.option,
            )?;
            let mut response_records =
                Records::new(&response_key, &response_iv, header.security, header.option)?;
            let mut buf = vec![0u8; 16 * 1024];
            if server {
                // The server consumes request records and produces response records.
                let request_to_app = async {
                    while let Some(chunk) = request_records.read_record(&mut wire_read).await? {
                        app_write.write_all(&chunk).await?;
                    }
                    app_write.shutdown().await
                };
                let app_to_response = async {
                    write_response_header(&mut wire_write, &header).await?;
                    loop {
                        let n = app_read.read(&mut buf).await?;
                        if n == 0 {
                            response_records.write_termination(&mut wire_write).await?;
                            wire_write.shutdown().await?;
                            break;
                        }
                        response_records
                            .write_all(&mut wire_write, &buf[..n])
                            .await?;
                    }
                    Ok(())
                };
                tokio::try_join!(request_to_app, app_to_response).map(|_| ())
            } else {
                // The client produces request records and consumes response records.
                let app_to_request = async {
                    loop {
                        let n = app_read.read(&mut buf).await?;
                        if n == 0 {
                            request_records.write_termination(&mut wire_write).await?;
                            wire_write.shutdown().await?;
                            break;
                        }
                        request_records
                            .write_all(&mut wire_write, &buf[..n])
                            .await?;
                    }
                    Ok(())
                };
                let response_to_app = async {
                    read_response_header(&mut wire_read, &header).await?;
                    while let Some(chunk) = response_records.read_record(&mut wire_read).await? {
                        app_write.write_all(&chunk).await?;
                    }
                    app_write.shutdown().await
                };
                tokio::try_join!(app_to_request, response_to_app).map(|_| ())
            }
        }
        .await;
        let _ = result;
    });
    Box::pin(app)
}

fn wrap_packets<S>(inner: S, header: RequestHeader, server: bool) -> BoxStream
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    let (app, inbound, mut outbound) = crate::common::net::PacketStream::channel(64);
    tokio::spawn(async move {
        let (mut wire_read, mut wire_write) = split(inner);
        let setup: std::io::Result<_> = (|| {
            let (response_key, response_iv) = response_keys(&header);
            let request_records = Records::new(
                &header.request_body_key,
                &header.request_body_iv,
                header.security,
                header.option,
            )?;
            let response_records =
                Records::new(&response_key, &response_iv, header.security, header.option)?;
            Ok((request_records, response_records))
        })();
        let (mut request_records, mut response_records) = match setup {
            Ok(records) => records,
            Err(error) => {
                let _ = inbound.send(Err(error)).await;
                return;
            }
        };
        if server {
            let read_task = async {
                loop {
                    match request_records.read_record(&mut wire_read).await {
                        Ok(Some(chunk)) => {
                            if inbound.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            let _ = inbound.send(Err(error)).await;
                            break;
                        }
                    }
                }
            };
            let write_task = async {
                if write_response_header(&mut wire_write, &header)
                    .await
                    .is_err()
                {
                    return;
                }
                while let Some(packet) = outbound.recv().await {
                    if response_records
                        .write_all(&mut wire_write, &packet)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                let _ = response_records.write_termination(&mut wire_write).await;
                let _ = wire_write.shutdown().await;
            };
            tokio::join!(read_task, write_task);
        } else {
            let write_task = async {
                while let Some(packet) = outbound.recv().await {
                    if request_records
                        .write_all(&mut wire_write, &packet)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                let _ = request_records.write_termination(&mut wire_write).await;
                let _ = wire_write.shutdown().await;
            };
            let read_task = async {
                if let Err(error) = read_response_header(&mut wire_read, &header).await {
                    let _ = inbound.send(Err(error)).await;
                    return;
                }
                loop {
                    match response_records.read_record(&mut wire_read).await {
                        Ok(Some(chunk)) => {
                            if inbound.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            let _ = inbound.send(Err(error)).await;
                            break;
                        }
                    }
                }
            };
            tokio::join!(read_task, write_task);
        }
    });
    Box::pin(app)
}
