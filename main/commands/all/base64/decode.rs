use super::base64::{Failure, file_error, read_stdin};
use crate::common::base64::{GZIP_PREFIX, PREFIX};
use std::ffi::OsString;
use std::io::{Read, Write};

fn trim_space(mut value: &[u8]) -> &[u8] {
    fn edge(value: &[u8], start: bool) -> Option<(char, usize)> {
        for size in 1..=value.len().min(4) {
            let bytes = if start {
                &value[..size]
            } else {
                &value[value.len() - size..]
            };
            if let Ok(text) = std::str::from_utf8(bytes) {
                return text.chars().next().map(|ch| (ch, size));
            }
        }
        None
    }
    while let Some((ch, size)) = edge(value, true) {
        if !ch.is_whitespace() {
            break;
        }
        value = &value[size..];
    }
    while let Some((ch, size)) = edge(value, false) {
        if !ch.is_whitespace() {
            break;
        }
        value = &value[..value.len() - size];
    }
    value
}

pub(super) fn execute(
    args: &[OsString],
    gzip: bool,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), Failure> {
    let data = if args[0] == "-" || args[0] == "stdin:" {
        read_stdin(input)?
    } else {
        args[0].as_encoded_bytes().to_vec()
    };
    let value = trim_space(&data);
    let forced;
    let value = if gzip && !value.starts_with(GZIP_PREFIX.as_bytes()) {
        forced = [
            GZIP_PREFIX.as_bytes(),
            value.strip_prefix(PREFIX.as_bytes()).unwrap_or(value),
        ]
        .concat();
        forced.as_slice()
    } else {
        value
    };
    let decoded = crate::common::base64::decode(value)
        .map_err(|error| Failure::fatal(format!("failed to decode input: {error}")))?;
    if args.len() == 2 && args[1] != "-" {
        let mut file = std::fs::File::create(&args[1]).map_err(|error| {
            Failure::fatal(format!(
                "failed to write decoded output: {}",
                file_error("open", &args[1], &error)
            ))
        })?;
        file.write_all(&decoded).map_err(|error| {
            Failure::fatal(format!(
                "failed to write decoded output: {}",
                file_error("write", &args[1], &error)
            ))
        })
    } else {
        output
            .write_all(&decoded)
            .map_err(|error| Failure::fatal(format!("failed to write decoded output: {error}")))
    }
}
