use std::io;

/// Convenient type alias for `Result<T, SmuxError>`.
pub type Result<T> = std::result::Result<T, SmuxError>;

/// Error types for the smux library.
///
/// `SmuxError` represents all possible error conditions that can occur
/// when using the smux library, from I/O errors to protocol violations.
#[derive(Debug)]
pub enum SmuxError {
    Io(io::Error),

    InvalidProtocol(u8),

    FrameTooLarge { size: usize, max: usize },

    SessionClosed,

    StreamNotFound(u32),

    StreamAlreadyExists(u32),

    InvalidStreamId(u32),

    Config(String),

    InvalidFrame,

    Timeout,

    BufferOverflow,

    ProtocolViolation(String),

    InsufficientData,
}

impl std::fmt::Display for SmuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidProtocol(v) => write!(f, "Invalid protocol version: {v}"),
            Self::FrameTooLarge { size, max } => {
                write!(f, "Frame too large: {size} bytes (max: {max})")
            }
            Self::SessionClosed => write!(f, "Session closed"),
            Self::StreamNotFound(id) => write!(f, "Stream not found: {id}"),
            Self::StreamAlreadyExists(id) => write!(f, "Stream already exists: {id}"),
            Self::InvalidStreamId(id) => write!(f, "Invalid stream ID: {id}"),
            Self::Config(message) => write!(f, "Configuration error: {message}"),
            Self::InvalidFrame => write!(f, "Invalid frame format"),
            Self::Timeout => write!(f, "Connection timeout"),
            Self::BufferOverflow => write!(f, "Buffer overflow"),
            Self::ProtocolViolation(message) => {
                write!(f, "Protocol violation: {message}")
            }
            Self::InsufficientData => write!(f, "Insufficient data for frame parsing"),
        }
    }
}

impl std::error::Error for SmuxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for SmuxError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl SmuxError {
    pub fn is_recoverable(&self) -> bool {
        match self {
            SmuxError::Io(e) => matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ),
            SmuxError::Timeout => true,
            SmuxError::BufferOverflow => true,
            SmuxError::SessionClosed
            | SmuxError::InvalidProtocol(_)
            | SmuxError::Config(_)
            | SmuxError::ProtocolViolation(_)
            | SmuxError::InsufficientData => false,
            SmuxError::FrameTooLarge { .. }
            | SmuxError::StreamNotFound(_)
            | SmuxError::StreamAlreadyExists(_)
            | SmuxError::InvalidStreamId(_)
            | SmuxError::InvalidFrame => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error as IoError, ErrorKind};

    #[test]
    fn test_error_display() {
        let err = SmuxError::InvalidProtocol(2);
        assert_eq!(err.to_string(), "Invalid protocol version: 2");

        let err = SmuxError::FrameTooLarge {
            size: 1024,
            max: 512,
        };
        assert_eq!(err.to_string(), "Frame too large: 1024 bytes (max: 512)");

        let err = SmuxError::Config("Invalid setting".to_string());
        assert_eq!(err.to_string(), "Configuration error: Invalid setting");
    }

    #[test]
    fn test_io_error_conversion() {
        let io_err = IoError::new(ErrorKind::UnexpectedEof, "Connection lost");
        let smux_err: SmuxError = io_err.into();

        match smux_err {
            SmuxError::Io(_) => (),
            _ => panic!("Expected SmuxError::Io"),
        }
    }

    #[test]
    fn test_is_recoverable() {
        // Recoverable errors
        let would_block = SmuxError::Io(IoError::new(ErrorKind::WouldBlock, ""));
        assert!(would_block.is_recoverable());

        let interrupted = SmuxError::Io(IoError::new(ErrorKind::Interrupted, ""));
        assert!(interrupted.is_recoverable());

        let timeout = SmuxError::Timeout;
        assert!(timeout.is_recoverable());

        let buffer_overflow = SmuxError::BufferOverflow;
        assert!(buffer_overflow.is_recoverable());

        // Non-recoverable errors
        let session_closed = SmuxError::SessionClosed;
        assert!(!session_closed.is_recoverable());

        let invalid_protocol = SmuxError::InvalidProtocol(2);
        assert!(!invalid_protocol.is_recoverable());

        let config_err = SmuxError::Config("Invalid".to_string());
        assert!(!config_err.is_recoverable());

        let frame_too_large = SmuxError::FrameTooLarge {
            size: 1024,
            max: 512,
        };
        assert!(!frame_too_large.is_recoverable());

        let other_io_err = SmuxError::Io(IoError::new(ErrorKind::UnexpectedEof, ""));
        assert!(!other_io_err.is_recoverable());
    }
}
