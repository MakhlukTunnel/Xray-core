use std::fmt;

// Hand-written Display/Error/From (formerly thiserror derive):
// messages and source() chains are identical.
#[derive(Debug)]
pub enum IpStackError {
    UnsupportedTransportProtocol,
    InvalidPacket,
    ValueTooBigErrorU16(crate::proxy::tun::ipstack::headers::ValueTooBigError<u16>),
    ValueTooBigErrorUsize(crate::proxy::tun::ipstack::headers::ValueTooBigError<usize>),
    InvalidTcpPacket,
    IoError(std::io::Error),
    AcceptError,
    SendError(
        Box<tokio::sync::mpsc::error::SendError<crate::proxy::tun::ipstack::stream::IpStackStream>>,
    ),
    InvalidMtuSize(u16),
}

impl fmt::Display for IpStackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedTransportProtocol => {
                write!(f, "The transport protocol is not supported")
            }
            Self::InvalidPacket => write!(f, "The packet is invalid"),
            Self::ValueTooBigErrorU16(error) => write!(f, "ValueTooBigError<u16> {error}"),
            Self::ValueTooBigErrorUsize(error) => write!(f, "ValueTooBigError<usize> {error}"),
            Self::InvalidTcpPacket => write!(f, "Invalid Tcp packet"),
            Self::IoError(error) => write!(f, "IO error: {error}"),
            Self::AcceptError => write!(f, "Accept Error"),
            Self::SendError(error) => write!(f, "Send Error {error}"),
            Self::InvalidMtuSize(value) => {
                write!(
                    f,
                    "Invalid MTU size: {value} (bytes). Minimum MTU is 1280 bytes."
                )
            }
        }
    }
}

impl std::error::Error for IpStackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ValueTooBigErrorU16(error) => Some(error),
            Self::ValueTooBigErrorUsize(error) => Some(error),
            Self::IoError(error) => Some(error),
            Self::SendError(error) => Some(&**error),
            _ => None,
        }
    }
}

impl From<crate::proxy::tun::ipstack::headers::ValueTooBigError<u16>> for IpStackError {
    fn from(error: crate::proxy::tun::ipstack::headers::ValueTooBigError<u16>) -> Self {
        Self::ValueTooBigErrorU16(error)
    }
}

impl From<crate::proxy::tun::ipstack::headers::ValueTooBigError<usize>> for IpStackError {
    fn from(error: crate::proxy::tun::ipstack::headers::ValueTooBigError<usize>) -> Self {
        Self::ValueTooBigErrorUsize(error)
    }
}

impl From<std::io::Error> for IpStackError {
    fn from(error: std::io::Error) -> Self {
        Self::IoError(error)
    }
}

impl
    From<
        Box<tokio::sync::mpsc::error::SendError<crate::proxy::tun::ipstack::stream::IpStackStream>>,
    > for IpStackError
{
    fn from(
        error: Box<
            tokio::sync::mpsc::error::SendError<crate::proxy::tun::ipstack::stream::IpStackStream>,
        >,
    ) -> Self {
        Self::SendError(error)
    }
}

impl From<tokio::sync::mpsc::error::SendError<crate::proxy::tun::ipstack::stream::IpStackStream>>
    for IpStackError
{
    fn from(
        e: tokio::sync::mpsc::error::SendError<crate::proxy::tun::ipstack::stream::IpStackStream>,
    ) -> Self {
        IpStackError::SendError(Box::new(e))
    }
}

impl From<IpStackError> for std::io::Error {
    fn from(e: IpStackError) -> Self {
        match e {
            IpStackError::IoError(e) => e,
            _ => std::io::Error::other(e),
        }
    }
}

pub type Result<T, E = IpStackError> = std::result::Result<T, E>;
