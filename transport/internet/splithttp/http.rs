use crate::common::http_body::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
use crate::common::stream_ext::TryStreamExt;
use bytes::Bytes;
use hyper::body::{Frame, Incoming};
use std::{io, pin::Pin};
use tokio::io::AsyncRead;
use tokio_util::io::{ReaderStream, StreamReader};

pub(super) type Reader = Pin<Box<dyn AsyncRead + Send + Sync>>;
pub(super) type Body = BoxBody<Bytes, io::Error>;
pub(super) fn empty() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}
pub(super) fn full(bytes: Vec<u8>) -> Body {
    Full::new(Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed()
}
pub(super) fn body(reader: Reader) -> Body {
    BodyExt::boxed(StreamBody::new(
        ReaderStream::new(reader).map_ok(Frame::data),
    ))
}
pub(super) fn reader(body: Incoming) -> Reader {
    Box::pin(StreamReader::new(
        body.into_data_stream().map_err(io::Error::other),
    ))
}
pub(super) fn error(error: impl std::fmt::Display) -> crate::common::errors::Error {
    crate::common::errors::Error::Protocol(format!("XHTTP: {error}"))
}
