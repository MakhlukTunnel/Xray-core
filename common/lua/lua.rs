//! Mirrors Go common/lua/lua.go: shared Lua programs, state
//! management, and value conversion and validation helpers for Xray
//! scripts. The Go file is only the package documentation; the Rust
//! counterpart also holds the single text-chunk parse entry point
//! every script compile goes through, mirroring how the Go watchdog
//! test reaches `gopher-lua/parse.Parse` directly.

use mlua::{Lua, StdLib, prelude::LuaChunkMode as ChunkMode};
use std::fmt;

/// A Lua syntax error. `line` is the 1-based line the parser reports
/// for the first offending token when the message carries one (the
/// embedded Lua parser reports a line but no column, unlike
/// gopher-lua's `parse.Error` position). `message` is the parser's
/// message verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyntaxError {
    pub line: Option<usize>,
    pub message: String,
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SyntaxError {}

/// Parse a text chunk and return its dumped bytecode, like compiling
/// with `Program::compile` but from memory under an explicit chunk
/// name (Go `parse.Parse(reader, name)`). Only bytecode produced
/// here may later be loaded as a binary chunk.
pub(crate) fn parse(source: &[u8], name: &str) -> Result<Vec<u8>, SyntaxError> {
    let compiler = Lua::new_with(StdLib::NONE, Default::default()).map_err(syntax_error)?;
    let function = compiler
        .load(source)
        .set_name(name)
        .set_mode(ChunkMode::Text)
        .into_function()
        .map_err(syntax_error)?;
    Ok(function.dump(false))
}

fn syntax_error(error: mlua::Error) -> SyntaxError {
    let message = error.to_string();
    SyntaxError {
        line: reported_line(&message),
        message,
    }
}

/// Extract the line from a parser message of the form
/// `[string "name"]:LINE: ...` or `name:LINE: ...`. The chunk name
/// may itself contain colons, so only the bracketed form and a
/// trailing `:LINE:` before the first space are trusted.
fn reported_line(message: &str) -> Option<usize> {
    let rest = match message.find("]:") {
        Some(index) => &message[index + 2..],
        None => message,
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if !digits.is_empty() && rest[digits.len()..].starts_with(':') {
        return digits.parse().ok();
    }
    // `name:LINE: message`: take the first `:digits:` group whose
    // digits are followed by a space, scanning from the left; chunk
    // names with such a group are not produced by our callers.
    let bytes = message.as_bytes();
    for index in 0..bytes.len() {
        if bytes[index] != b':' {
            continue;
        }
        let start = index + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end > start && end + 1 < bytes.len() && bytes[end] == b':' && bytes[end + 1] == b' ' {
            return message[start..end].parse().ok();
        }
    }
    None
}
