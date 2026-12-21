use super::base64::{Failure, file_error, read_stdin};
use std::ffi::OsString;
use std::io::{Read, Write};

pub(super) fn execute(
    args: &[OsString],
    gzip: bool,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), Failure> {
    let data = if args[0] == "-" || args[0] == "stdin:" {
        read_stdin(input)?
    } else {
        std::fs::read(&args[0]).map_err(|error| {
            Failure::fatal(format!(
                "failed to read input: {}",
                file_error(
                    if error.kind() == std::io::ErrorKind::IsADirectory {
                        "read"
                    } else {
                        "open"
                    },
                    &args[0],
                    &error
                )
            ))
        })?
    };
    let value = crate::common::base64::encode(&data, gzip)
        .map_err(|error| Failure::fatal(format!("failed to encode input: {error}")))?;
    writeln!(output, "{value}")
        .map_err(|error| Failure::fatal(format!("failed to write encoded output: {error}")))
}
