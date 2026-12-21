//! Mirror of the baseline `common/net/find_process_ios.go`
//! (`//go:build ios`): process lookup is not supported on iOS, where
//! the sandbox does not expose other processes' sockets.

use crate::common::errors::{Error, Result};

pub fn find_process(
    _network: &str,
    _src_ip: &str,
    _src_port: u16,
    _dest_ip: &str,
    _dest_port: u16,
) -> Result<(u32, String, String)> {
    Err(Error::Message(
        "process lookup is not supported on this platform".into(),
    ))
}
