use super::{GZIP_PREFIX, PREFIX};
use crate::common::base64::{Engine, engine::general_purpose::STANDARD};
use crate::common::errors::{Error, Result};
use std::io::Write;

/// Encode arbitrary bytes, optionally using a best-compression gzip member.
pub fn encode(data: &[u8], gzip: bool) -> Result<String> {
    if !gzip {
        return Ok(format!("{PREFIX}{}", STANDARD.encode(data)));
    }
    // Go's gzip writer uses an unset modification time and unknown OS (255).
    let mut writer = flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), flate2::Compression::best());
    let failure =
        |error| Error::Message(format!("common/base64: failed to compress gzip > {error}"));
    writer.write_all(data).map_err(failure)?;
    let compressed = writer.finish().map_err(failure)?;
    Ok(format!("{GZIP_PREFIX}{}", STANDARD.encode(compressed)))
}
