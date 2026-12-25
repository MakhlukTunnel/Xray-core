use crate::common::errors::{Error, Result};
use crate::infra::conf::Config;
use std::fs;
use std::path::Path;

pub fn load_config_file<P: AsRef<Path>>(path: P) -> Result<String> {
    fs::read_to_string(path).map_err(Error::Io)
}

/// Go `platform.UseStrictJSON`: env `xray.json.strict=true` (or the
/// normalized `XRAY_JSON_STRICT=true`) disables the comment-stripping
/// reader for JSON configs.
pub fn use_strict_json() -> bool {
    crate::common::platform::EnvFlag::new("xray.json.strict").get_value(String::new) == "true"
}

/// Translate a serde_json syntax error into Go encoding/json wording
/// for the common cases; type errors keep the serde text.
pub fn go_json_error_message(data: &[u8], err: &serde_json::Error) -> String {
    let text = String::from_utf8_lossy(data);
    let line_text = text
        .lines()
        .nth(err.line().saturating_sub(1))
        .unwrap_or_default();
    let chars: Vec<char> = line_text.chars().collect();
    let col = err.column();
    let at = |index: usize| chars.get(index).copied();
    let message = err.to_string();
    if message.starts_with("expected ident") {
        let start = (0..col.saturating_sub(1))
            .rev()
            .find(|&i| !chars.get(i).is_some_and(|c| c.is_ascii_alphabetic()))
            .map_or(0, |i| i + 1);
        let word: String = chars[start..]
            .iter()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        for literal in ["true", "false", "null"] {
            if word.starts_with(&literal[..1]) {
                let offset = col - 1 - start;
                if let (Some(got), Some(want)) = (at(col - 1), literal.chars().nth(offset)) {
                    return format!(
                        "invalid character '{got}' in literal {literal} (expecting '{want}')"
                    );
                }
            }
        }
    }
    if message.starts_with("expected value") {
        if let Some(got) = at(col - 1) {
            return format!("invalid character '{got}' looking for beginning of value");
        }
        return "unexpected end of JSON input".into();
    }
    if message.starts_with("key must be a string")
        && let Some(got) = at(col - 1)
    {
        return format!("invalid character '{got}' looking for beginning of object key string");
    }
    if message.starts_with("trailing characters")
        && let Some(got) = at(col - 1)
    {
        return format!("invalid character '{got}' after top-level value");
    }
    if message.starts_with("EOF while parsing") {
        return "unexpected end of JSON input".into();
    }
    message
        .split(" at line ")
        .next()
        .unwrap_or(&message)
        .to_string()
}

fn json_error(data: &[u8], err: serde_json::Error) -> Error {
    if err.line() > 0 {
        Error::Message(format!(
            "infra/conf/serial: failed to read config file at line {} char {} > {}",
            err.line(),
            err.column(),
            go_json_error_message(data, &err)
        ))
    } else {
        Error::Message(format!(
            "infra/conf/serial: failed to read config file > {err}"
        ))
    }
}

/// Port of `DecodeJSONConfig`: permissive JSON with Java/Python-style
/// comments stripped by `infra/conf/json.Reader`, unless strict mode.
pub fn decode_json_config(data: &[u8]) -> Result<Config> {
    if use_strict_json() {
        return decode_json_config_strict(data);
    }
    let filtered = super::super::json::reader::filter_comments_cow(data);
    serde_json::from_slice(&filtered).map_err(|err| json_error(&filtered, err))
}

/// Port of `DecodeJSONConfigStrict`.
pub fn decode_json_config_strict(data: &[u8]) -> Result<Config> {
    serde_json::from_slice(data)
        .map_err(|err| Error::Message(format!("failed to parse remote JSON config > {err}")))
}

/// Port of `DecodeYAMLConfig`: YAML is converted to JSON first
/// (ghodss/yaml in Go, i.e. yaml.v2 semantics), then decoded as JSON
/// config.
pub fn decode_yaml_config(data: &[u8]) -> Result<Config> {
    let json = yaml::parse(data)
        .map_err(|err| Error::Message(format!("failed to convert yaml to json > {err}")))?;
    // Deserialize straight from the value tree: no JSON bytes
    // round-trip (peak memory halved for large configs).
    serde::Deserialize::deserialize(&json).map_err(|err: serde_json::Error| {
        Error::Message(format!("failed to convert yaml to json > {err}"))
    })
}

/// Port of `DecodeTOMLConfig`: TOML is converted to a map, marshaled to
/// JSON, then decoded as JSON config (pelletier/go-toml in Go).
pub fn decode_toml_config(data: &[u8]) -> Result<Config> {
    let text = std::str::from_utf8(data)
        .map_err(|err| Error::Message(format!("failed to convert toml to map > {err}")))?;
    let value = toml::parse(text)
        .map_err(|err| Error::Message(format!("failed to convert toml to map > {err}")))?;
    serde::Deserialize::deserialize(&value).map_err(|err: serde_json::Error| {
        Error::Message(format!("failed to convert map to json > {err}"))
    })
}

pub fn decode_config_by_format(format: &str, data: &[u8]) -> Result<Config> {
    match format {
        "json" => decode_json_config(data),
        "yaml" => decode_yaml_config(data),
        "toml" => decode_toml_config(data),
        _ => Err(Error::Message(format!(
            "failed to decode config > unknown format: {format}"
        ))),
    }
}

/// Minimal TOML parser covering the config surface: key/value pairs,
/// dotted keys, tables, arrays of tables, inline tables, arrays,
/// basic/literal (multi-line) strings, integers (dec/hex/oct/bin with
/// underscores), floats, booleans and datetimes (kept as strings, as
/// go-toml marshals them to JSON strings). Duplicate definitions are
/// errors, matching go-toml.
mod toml {
    use serde_json::{Map, Value};

    pub fn parse(text: &str) -> Result<Value, String> {
        let mut parser = Parser {
            chars: text.chars().peekable(),
            line: 1,
        };
        parser.document()
    }

    struct Parser<'a> {
        chars: std::iter::Peekable<std::str::Chars<'a>>,
        line: usize,
    }

    impl Parser<'_> {
        fn err(&self, message: &str) -> String {
            format!("(1, {}) {message}", self.line)
        }

        fn peek(&mut self) -> Option<char> {
            self.chars.peek().copied()
        }

        fn bump(&mut self) -> Option<char> {
            let c = self.chars.next()?;
            if c == '\n' {
                self.line += 1;
            }
            Some(c)
        }

        fn skip_ws(&mut self) {
            while matches!(self.peek(), Some(' ' | '\t')) {
                self.bump();
            }
        }

        fn skip_ws_newlines_comments(&mut self) {
            loop {
                match self.peek() {
                    Some(' ' | '\t' | '\n' | '\r') => {
                        self.bump();
                    }
                    Some('#') => {
                        while let Some(c) = self.peek() {
                            if c == '\n' {
                                break;
                            }
                            self.bump();
                        }
                    }
                    _ => break,
                }
            }
        }

        fn expect(&mut self, want: char) -> Result<(), String> {
            self.skip_ws();
            if self.bump() == Some(want) {
                Ok(())
            } else {
                Err(self.err(&format!("expected {want}")))
            }
        }

        fn document(&mut self) -> Result<Value, String> {
            let mut root = Map::new();
            let mut current: Vec<String> = Vec::new();
            loop {
                self.skip_ws_newlines_comments();
                match self.peek() {
                    None => break,
                    Some('[') => {
                        self.bump();
                        let array = self.peek() == Some('[');
                        if array {
                            self.bump();
                        }
                        current = self.key_path()?;
                        self.skip_ws();
                        if array {
                            self.expect(']')?;
                            self.expect(']')?;
                            append_table(&mut root, &current).map_err(|e| self.err(&e))?;
                        } else {
                            self.expect(']')?;
                            ensure_table(&mut root, &current).map_err(|e| self.err(&e))?;
                        }
                        self.end_of_line()?;
                    }
                    Some(_) => {
                        let path = self.key_path()?;
                        self.expect('=')?;
                        self.skip_ws();
                        let value = self.value()?;
                        let mut full = current.clone();
                        full.extend(path);
                        insert_value(&mut root, &full, value).map_err(|e| self.err(&e))?;
                        self.end_of_line()?;
                    }
                }
            }
            Ok(Value::Object(root))
        }

        fn end_of_line(&mut self) -> Result<(), String> {
            self.skip_ws();
            match self.peek() {
                None => Ok(()),
                Some('#') => {
                    while let Some(c) = self.peek() {
                        if c == '\n' {
                            break;
                        }
                        self.bump();
                    }
                    Ok(())
                }
                Some('\n' | '\r') => Ok(()),
                Some(c) => Err(self.err(&format!("expected newline but got {c:?} instead"))),
            }
        }

        fn key_path(&mut self) -> Result<Vec<String>, String> {
            let mut path = Vec::new();
            loop {
                self.skip_ws();
                path.push(self.key()?);
                self.skip_ws();
                if self.peek() == Some('.') {
                    self.bump();
                } else {
                    return Ok(path);
                }
            }
        }

        fn key(&mut self) -> Result<String, String> {
            match self.peek() {
                Some('"') => self.basic_string(),
                Some('\'') => self.literal_string(),
                _ => {
                    let mut key = String::new();
                    while let Some(c) = self.peek() {
                        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                            key.push(c);
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    if key.is_empty() {
                        Err(self.err("expected key"))
                    } else {
                        Ok(key)
                    }
                }
            }
        }

        fn basic_string(&mut self) -> Result<String, String> {
            // Opening quote; multi-line form starts with three quotes.
            self.bump();
            let multiline = self.peek() == Some('"') && {
                let mut lookahead = self.chars.clone();
                lookahead.next() == Some('"') && lookahead.next() == Some('"')
            };
            if multiline {
                self.bump();
                self.bump();
                if self.peek() == Some('\n') {
                    self.bump();
                } else if self.peek() == Some('\r') {
                    self.bump();
                    if self.peek() == Some('\n') {
                        self.bump();
                    }
                }
            }
            let mut out = String::new();
            loop {
                let Some(c) = self.bump() else {
                    return Err(self.err("unterminated string"));
                };
                match c {
                    '"' if multiline => {
                        if self.peek() == Some('"') {
                            let mut lookahead = self.chars.clone();
                            if lookahead.next() == Some('"') && lookahead.next() == Some('"') {
                                self.bump();
                                self.bump();
                                return Ok(out);
                            }
                        }
                        out.push(c);
                    }
                    '"' => return Ok(out),
                    '\n' if !multiline => return Err(self.err("unterminated string")),
                    '\\' => {
                        if multiline {
                            // Line-ending backslash trims following whitespace.
                            let mut lookahead = self.chars.clone();
                            let mut only_ws = true;
                            let mut saw_newline = false;
                            for next in lookahead.by_ref() {
                                match next {
                                    ' ' | '\t' | '\r' => {}
                                    '\n' => {
                                        saw_newline = true;
                                        break;
                                    }
                                    _ => {
                                        only_ws = false;
                                        break;
                                    }
                                }
                            }
                            if only_ws && saw_newline {
                                while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                                    self.bump();
                                }
                                continue;
                            }
                        }
                        let Some(esc) = self.bump() else {
                            return Err(self.err("unterminated escape"));
                        };
                        match esc {
                            'b' => out.push('\u{8}'),
                            't' => out.push('\t'),
                            'n' => out.push('\n'),
                            'f' => out.push('\u{c}'),
                            'r' => out.push('\r'),
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            'e' => out.push('\u{1b}'),
                            'u' | 'U' => {
                                let digits = if esc == 'u' { 4 } else { 8 };
                                let mut code = 0u32;
                                for _ in 0..digits {
                                    let Some(d) = self.bump().and_then(|c| c.to_digit(16)) else {
                                        return Err(self.err("invalid unicode escape"));
                                    };
                                    code = code * 16 + d;
                                }
                                out.push(
                                    char::from_u32(code)
                                        .ok_or_else(|| self.err("invalid unicode escape"))?,
                                );
                            }
                            _ => return Err(self.err("invalid escape sequence")),
                        }
                    }
                    _ => out.push(c),
                }
            }
        }

        fn literal_string(&mut self) -> Result<String, String> {
            self.bump();
            let multiline = self.peek() == Some('\'') && {
                let mut lookahead = self.chars.clone();
                lookahead.next() == Some('\'') && lookahead.next() == Some('\'')
            };
            if multiline {
                self.bump();
                self.bump();
                if self.peek() == Some('\n') {
                    self.bump();
                }
            }
            let mut out = String::new();
            loop {
                let Some(c) = self.bump() else {
                    return Err(self.err("unterminated string"));
                };
                match c {
                    '\'' if multiline => {
                        if self.peek() == Some('\'') {
                            let mut lookahead = self.chars.clone();
                            if lookahead.next() == Some('\'') && lookahead.next() == Some('\'') {
                                self.bump();
                                self.bump();
                                return Ok(out);
                            }
                        }
                        out.push(c);
                    }
                    '\'' => return Ok(out),
                    '\n' if !multiline => return Err(self.err("unterminated string")),
                    _ => out.push(c),
                }
            }
        }

        fn value(&mut self) -> Result<Value, String> {
            match self.peek() {
                Some('"') => Ok(Value::String(self.basic_string()?)),
                Some('\'') => Ok(Value::String(self.literal_string()?)),
                Some('[') => self.array(),
                Some('{') => self.inline_table(),
                _ => self.scalar(),
            }
        }

        fn array(&mut self) -> Result<Value, String> {
            self.bump();
            let mut items = Vec::new();
            loop {
                self.skip_ws_newlines_comments();
                match self.peek() {
                    Some(']') => {
                        self.bump();
                        return Ok(Value::Array(items));
                    }
                    None => return Err(self.err("unterminated array")),
                    _ => {
                        items.push(self.value()?);
                        self.skip_ws_newlines_comments();
                        match self.peek() {
                            Some(',') => {
                                self.bump();
                            }
                            Some(']') => {}
                            _ => return Err(self.err("expected comma or closing bracket")),
                        }
                    }
                }
            }
        }

        fn inline_table(&mut self) -> Result<Value, String> {
            self.bump();
            let mut table = Map::new();
            loop {
                self.skip_ws();
                match self.peek() {
                    Some('}') => {
                        self.bump();
                        return Ok(Value::Object(table));
                    }
                    None => return Err(self.err("unterminated inline table")),
                    _ => {
                        let path = self.key_path()?;
                        self.expect('=')?;
                        self.skip_ws();
                        let value = self.value()?;
                        insert_value(&mut table, &path, value).map_err(|e| self.err(&e))?;
                        self.skip_ws();
                        match self.peek() {
                            Some(',') => {
                                self.bump();
                            }
                            Some('}') => {}
                            _ => return Err(self.err("expected comma or closing brace")),
                        }
                    }
                }
            }
        }

        fn scalar(&mut self) -> Result<Value, String> {
            let mut token = String::new();
            while let Some(c) = self.peek() {
                if matches!(c, ' ' | '\t' | '\n' | '\r' | ',' | ']' | '}' | '#') {
                    break;
                }
                token.push(c);
                self.bump();
            }
            if token.is_empty() {
                return Err(self.err("expected value"));
            }
            match token.as_str() {
                "true" => return Ok(Value::Bool(true)),
                "false" => return Ok(Value::Bool(false)),
                "inf" | "+inf" => return Ok(Value::from(f64::INFINITY)),
                "-inf" => return Ok(Value::from(f64::NEG_INFINITY)),
                "nan" | "+nan" | "-nan" => return Ok(Value::Null),
                _ => {}
            }
            let cleaned: String = token.chars().filter(|c| *c != '_').collect();
            if let Some(hex) = cleaned.strip_prefix("0x") {
                return i64::from_str_radix(hex, 16)
                    .map(Value::from)
                    .map_err(|_| self.err("invalid hexadecimal integer"));
            }
            if let Some(oct) = cleaned.strip_prefix("0o") {
                return i64::from_str_radix(oct, 8)
                    .map(Value::from)
                    .map_err(|_| self.err("invalid octal integer"));
            }
            if let Some(bin) = cleaned.strip_prefix("0b") {
                return i64::from_str_radix(bin, 2)
                    .map(Value::from)
                    .map_err(|_| self.err("invalid binary integer"));
            }
            if let Ok(int) = cleaned.parse::<i64>() {
                return Ok(Value::from(int));
            }
            if let Ok(float) = cleaned.parse::<f64>()
                && cleaned.contains(['.', 'e', 'E'])
            {
                return serde_json::Number::from_f64(float)
                    .map(Value::Number)
                    .ok_or_else(|| self.err("invalid float"));
            }
            // Datetimes and times marshal to JSON strings in go-toml.
            if token.chars().next().is_some_and(|c| c.is_ascii_digit())
                && (token.contains('-') || token.contains(':'))
            {
                // A space may separate date and time; the time part was
                // left for the caller only in that form.
                return Ok(Value::String(token));
            }
            Err(self.err(&format!("invalid value: {token}")))
        }
    }

    fn table_mut<'a>(
        root: &'a mut Map<String, Value>,
        path: &[String],
    ) -> Result<&'a mut Map<String, Value>, String> {
        let mut current = root;
        for key in path {
            let entry = current
                .entry(key.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            current = match entry {
                Value::Object(map) => map,
                Value::Array(items) => match items.last_mut() {
                    Some(Value::Object(map)) => map,
                    _ => return Err(format!("key {key} is not a table")),
                },
                _ => return Err(format!("key {key} is not a table")),
            };
        }
        Ok(current)
    }

    fn ensure_table(root: &mut Map<String, Value>, path: &[String]) -> Result<(), String> {
        table_mut(root, path).map(|_| ())
    }

    fn append_table(root: &mut Map<String, Value>, path: &[String]) -> Result<(), String> {
        let (last, parents) = path.split_last().ok_or("empty table path")?;
        let parent = table_mut(root, parents)?;
        let entry = parent
            .entry(last.clone())
            .or_insert_with(|| Value::Array(Vec::new()));
        match entry {
            Value::Array(items) => {
                items.push(Value::Object(Map::new()));
                Ok(())
            }
            _ => Err(format!("key {last} is not an array of tables")),
        }
    }

    fn insert_value(
        root: &mut Map<String, Value>,
        path: &[String],
        value: Value,
    ) -> Result<(), String> {
        let (last, parents) = path.split_last().ok_or("empty key path")?;
        let parent = table_mut(root, parents)?;
        if parent.contains_key(last) {
            return Err(format!("key {last} is already defined"));
        }
        parent.insert(last.clone(), value);
        Ok(())
    }
}

/// Minimal YAML parser producing JSON values directly, matching the
/// Go ghodss/yaml conversion (yaml.v2 semantics) for the config
/// surface: block/flow mappings and sequences, quoted/plain/block
/// scalars, anchors/aliases/merge keys, tags (core tags honored,
/// others ignored), comments, directives and document markers.
/// Scalar resolution follows yaml.v2: YAML 1.1 booleans
/// (y/yes/n/no/on/off included), null spellings, hex/octal/binary
/// and underscore integers, floats; timestamps stay strings, and
/// .inf/.nan fail like Go's JSON marshal of them. Only the first
/// document is read, as in ghodss/yaml.
mod yaml {
    use serde_json::{Map, Value};
    use std::collections::HashMap;

    pub fn parse(data: &[u8]) -> Result<Value, String> {
        let text = decode_text(data)?;
        let mut parser = Parser {
            lines: text
                .lines()
                .map(|line| line.strip_suffix('\r').unwrap_or(line).to_string())
                .collect(),
            pos: 0,
            anchors: HashMap::new(),
        };
        parser.document()
    }

    fn decode_text(data: &[u8]) -> Result<String, String> {
        // yaml.v2 accepts UTF-16 with a BOM as well as UTF-8.
        if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
            return decode_utf16(rest, u16::from_le_bytes);
        }
        if let Some(rest) = data.strip_prefix(&[0xFE, 0xFF]) {
            return decode_utf16(rest, u16::from_be_bytes);
        }
        let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
        String::from_utf8(data.to_vec()).map_err(|err| format!("yaml: invalid utf-8: {err}"))
    }

    fn decode_utf16(data: &[u8], read: fn([u8; 2]) -> u16) -> Result<String, String> {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|pair| read([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).map_err(|err| format!("yaml: invalid utf-16: {err}"))
    }

    struct Parser {
        lines: Vec<String>,
        pos: usize,
        anchors: HashMap<String, Value>,
    }

    /// (index, indent, content) of the next significant line.
    type SigLine = (usize, usize, String);

    fn indent_and_content(raw: &str) -> Result<(usize, &str), String> {
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        let content = &raw[indent..];
        if content.starts_with('\t') && !content.trim().is_empty() {
            return Err("found character that cannot start any token".into());
        }
        Ok((indent, content))
    }

    fn is_blank_or_comment(content: &str) -> bool {
        let trimmed = content.trim();
        trimmed.is_empty() || trimmed.starts_with('#')
    }

    fn is_seq_entry(content: &str) -> bool {
        content == "-" || content.starts_with("- ") || content.starts_with("-\t")
    }

    fn is_explicit_key(content: &str) -> bool {
        content == "?" || content.starts_with("? ") || content.starts_with("?\t")
    }

    /// Cut a trailing ` #comment` from a plain scalar.
    fn strip_comment(text: &str) -> &str {
        let bytes = text.as_bytes();
        for (index, &byte) in bytes.iter().enumerate() {
            if byte == b'#' && (index == 0 || bytes[index - 1] == b' ' || bytes[index - 1] == b'\t')
            {
                return text[..index].trim_end();
            }
        }
        text.trim_end()
    }

    impl Parser {
        fn err(&self, line: usize, message: &str) -> String {
            format!("yaml: line {}: {message}", line + 1)
        }

        fn peek_sig(&self) -> Result<Option<SigLine>, String> {
            for index in self.pos..self.lines.len() {
                let (indent, content) = indent_and_content(&self.lines[index])
                    .map_err(|message| self.err(index, &message))?;
                if !is_blank_or_comment(content) {
                    return Ok(Some((index, indent, content.to_string())));
                }
            }
            Ok(None)
        }

        fn document(&mut self) -> Result<Value, String> {
            // Directives (%YAML, %TAG, ...) precede the document.
            while let Some((index, _, content)) = self.peek_sig()? {
                if content.starts_with('%') {
                    self.pos = index + 1;
                } else {
                    break;
                }
            }
            let value = match self.peek_sig()? {
                None => Value::Null,
                Some((index, _indent, content)) if content == "..." => {
                    self.pos = index + 1;
                    Value::Null
                }
                Some((index, indent, content))
                    if content == "---"
                        || content.starts_with("--- ")
                        || content.starts_with("---\t") =>
                {
                    self.pos = index + 1;
                    let rest = content[3..].trim_start();
                    if rest.is_empty() || rest.starts_with('#') {
                        self.block_or_null(-1, false)?
                    } else {
                        let col = indent + (content.len() - rest.len());
                        self.inline_node(rest, col, -1, true, true, false)?
                    }
                }
                Some(_) => self.parse_block_node()?,
            };
            // ghodss/yaml reads a single document; anything after a
            // document marker is ignored, other trailing content is
            // an error.
            if let Some((index, _, content)) = self.peek_sig()?
                && !(content == "---"
                    || content.starts_with("--- ")
                    || content == "..."
                    || content.starts_with('%'))
            {
                return Err(self.err(index, "did not find expected <document start>"));
            }
            Ok(value)
        }

        /// Value on following lines: a block node indented deeper
        /// than `parent`, an indentless sequence at `parent` when
        /// allowed (mapping values), or null.
        fn block_or_null(&mut self, parent: i32, allow_seq_same: bool) -> Result<Value, String> {
            match self.peek_sig()? {
                None => Ok(Value::Null),
                Some((_, indent, _content)) if (indent as i32) > parent => self.parse_block_node(),
                Some((_, indent, content))
                    if allow_seq_same && indent as i32 == parent && is_seq_entry(&content) =>
                {
                    self.parse_sequence(indent, None)
                }
                _ => Ok(Value::Null),
            }
        }

        fn parse_block_node(&mut self) -> Result<Value, String> {
            let (index, indent, content) = self
                .peek_sig()?
                .ok_or_else(|| "yaml: unexpected end of input".to_string())?;
            if is_seq_entry(&content) {
                return self.parse_sequence(indent, None);
            }
            if is_explicit_key(&content) || find_mapping_colon(&content).is_some() {
                return self.parse_mapping(indent, None);
            }
            self.pos = index + 1;
            self.inline_node(&content, indent, indent as i32 - 1, false, false, true)
        }

        fn parse_sequence(
            &mut self,
            indent: usize,
            first: Option<String>,
        ) -> Result<Value, String> {
            let mut items = Vec::new();
            let mut first = first;
            loop {
                let content = match first.take() {
                    Some(content) => content,
                    None => match self.peek_sig()? {
                        Some((index, line_indent, content))
                            if line_indent == indent && is_seq_entry(&content) =>
                        {
                            self.pos = index + 1;
                            content
                        }
                        _ => break,
                    },
                };
                let rest = content[1..].trim_start_matches([' ', '\t']);
                let col = if rest.is_empty() {
                    indent + 2
                } else {
                    indent + (content.len() - rest.len())
                };
                items.push(self.value_after_indicator(rest, col, indent as i32, false, true)?);
            }
            Ok(Value::Array(items))
        }

        fn parse_mapping(&mut self, indent: usize, first: Option<String>) -> Result<Value, String> {
            let mut explicit = Map::new();
            let mut merges: Vec<Value> = Vec::new();
            let mut first = first;
            loop {
                let content = match first.take() {
                    Some(content) => content,
                    None => match self.peek_sig()? {
                        Some((index, line_indent, content))
                            if line_indent == indent
                                && (is_explicit_key(&content)
                                    || find_mapping_colon(&content).is_some()) =>
                        {
                            self.pos = index + 1;
                            content
                        }
                        _ => break,
                    },
                };
                if is_explicit_key(&content) {
                    let rest = content[1..].trim_start_matches([' ', '\t']);
                    if !rest.is_empty() && find_mapping_colon(rest).is_some() {
                        // "? key: value" on one line.
                        self.mapping_entry(rest, indent, &mut explicit, &mut merges)?;
                        continue;
                    }
                    let key = if rest.is_empty() || rest.starts_with('#') {
                        self.block_or_null(indent as i32, false)?
                    } else {
                        self.inline_node(rest, indent + 2, indent as i32, false, false, false)?
                    };
                    let value = match self.peek_sig()? {
                        Some((index, line_indent, line))
                            if line_indent == indent
                                && (line == ":"
                                    || line.starts_with(": ")
                                    || line.starts_with(":\t")) =>
                        {
                            self.pos = index + 1;
                            let rest = line[1..].trim_start_matches([' ', '\t']);
                            let col = indent + (line.len() - rest.len());
                            self.value_after_indicator(rest, col, indent as i32, true, false)?
                        }
                        _ => Value::Null,
                    };
                    let merge = rest == "<<";
                    insert_entry(&mut explicit, &mut merges, key, value, merge)?;
                } else {
                    self.mapping_entry(&content, indent, &mut explicit, &mut merges)?;
                }
            }
            combine_mapping(explicit, merges)
        }

        fn mapping_entry(
            &mut self,
            content: &str,
            indent: usize,
            explicit: &mut Map<String, Value>,
            merges: &mut Vec<Value>,
        ) -> Result<(), String> {
            let colon = find_mapping_colon(content)
                .ok_or_else(|| "yaml: could not find expected ':'".to_string())?;
            let key_text = content[..colon].trim();
            let rest = content[colon + 1..].trim_start_matches([' ', '\t']);
            let col = indent + (content.len() - rest.len());
            let value = self.value_after_indicator(rest, col, indent as i32, true, false)?;
            if key_text == "<<" {
                merges.push(value);
                return Ok(());
            }
            let key = self.parse_key(key_text)?;
            insert_entry(explicit, merges, key, value, false)
        }

        /// Value following `key:` or `- `: inline on the same line,
        /// a nested block, or null.
        fn value_after_indicator(
            &mut self,
            rest: &str,
            col: usize,
            parent: i32,
            allow_seq_same: bool,
            from_seq: bool,
        ) -> Result<Value, String> {
            if rest.is_empty() || rest.starts_with('#') {
                self.block_or_null(parent, allow_seq_same)
            } else {
                self.inline_node(rest, col, parent, from_seq, from_seq, allow_seq_same)
            }
        }

        /// Node starting on an already-consumed line at column `col`;
        /// `parent` is the indentation of the containing indicator.
        fn inline_node(
            &mut self,
            text: &str,
            col: usize,
            parent: i32,
            allow_map: bool,
            allow_seq: bool,
            allow_seq_same: bool,
        ) -> Result<Value, String> {
            let (anchor, tag, rest) = strip_anchor_tag(text);
            let value = if rest.is_empty() || rest.starts_with('#') {
                self.block_or_null(parent, allow_seq_same)?
            } else if allow_seq && is_seq_entry(rest) {
                self.parse_sequence(col, Some(rest.to_string()))?
            } else if allow_map && (is_explicit_key(rest) || find_mapping_colon(rest).is_some()) {
                self.parse_mapping(col, Some(rest.to_string()))?
            } else if let Some(name) = rest.strip_prefix('*') {
                let name = name.split([' ', '\t', '#']).next().unwrap_or_default();
                let trailing = strip_comment(rest[1 + name.len()..].trim_start());
                if !trailing.is_empty() {
                    return Err("yaml: did not find expected node content".to_string());
                }
                self.anchors
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("yaml: unknown anchor '{name}' referenced"))?
            } else if is_block_scalar_header(rest) {
                self.block_scalar(rest, parent)?
            } else if rest.starts_with('[') || rest.starts_with('{') {
                let gathered = self.gather_flow(rest)?;
                let mut flow = FlowParser::new(&gathered, &mut self.anchors);
                let value = flow.parse_value(false)?;
                flow.finish()?;
                value
            } else if rest.starts_with('"') || rest.starts_with('\'') {
                let gathered = self.gather_quoted(rest)?;
                let chars: Vec<char> = gathered.chars().collect();
                let (decoded, end) = decode_quoted(&chars, 0)?;
                let trailing: String = chars[end..].iter().collect();
                if !strip_comment(trailing.trim()).is_empty() {
                    return Err("yaml: did not find expected node content".into());
                }
                apply_tag(tag.as_deref(), &decoded, true)?
            } else {
                if find_mapping_colon(rest).is_some() {
                    return Err("yaml: mapping values are not allowed in this context".into());
                }
                let plain = self.plain_scalar(rest, col, parent)?;
                apply_tag(tag.as_deref(), &plain, false)?
            };
            if let Some(anchor) = anchor {
                self.anchors.insert(anchor, value.clone());
            }
            Ok(value)
        }

        fn parse_key(&mut self, text: &str) -> Result<Value, String> {
            let (anchor, tag, rest) = strip_anchor_tag(text);
            let value = if rest.starts_with('"') || rest.starts_with('\'') {
                let chars: Vec<char> = rest.chars().collect();
                let (decoded, _) = decode_quoted(&chars, 0)?;
                apply_tag(tag.as_deref(), &decoded, true)?
            } else if rest.starts_with('[') || rest.starts_with('{') {
                let mut flow = FlowParser::new(rest, &mut self.anchors);
                let value = flow.parse_value(false)?;
                flow.finish()?;
                value
            } else if let Some(name) = rest.strip_prefix('*') {
                self.anchors
                    .get(name.trim())
                    .cloned()
                    .ok_or_else(|| format!("yaml: unknown anchor '{}' referenced", name.trim()))?
            } else {
                apply_tag(tag.as_deref(), strip_comment(rest), false)?
            };
            if let Some(anchor) = anchor {
                self.anchors.insert(anchor, value.clone());
            }
            Ok(value)
        }

        /// Plain scalar plus folded continuation lines.
        fn plain_scalar(&mut self, first: &str, col: usize, parent: i32) -> Result<String, String> {
            let mut out = strip_comment(first).to_string();
            loop {
                // Look ahead over blank/comment lines to the next
                // significant line without consuming them yet.
                let mut blank_lines = 0usize;
                let mut next = None;
                for index in self.pos..self.lines.len() {
                    let (indent, content) = indent_and_content(&self.lines[index])
                        .map_err(|message| self.err(index, &message))?;
                    if content.trim().is_empty() {
                        blank_lines += 1;
                    } else if content.trim_start().starts_with('#') {
                        // Comment lines do not break a plain scalar.
                    } else {
                        next = Some((index, indent, content.to_string()));
                        break;
                    }
                }
                let Some((index, indent, content)) = next else {
                    break;
                };
                if indent as i32 <= parent {
                    break;
                }
                if indent <= col
                    && (is_seq_entry(&content)
                        || is_explicit_key(&content)
                        || find_mapping_colon(&content).is_some())
                {
                    break;
                }
                self.pos = index + 1;
                if blank_lines == 0 {
                    out.push(' ');
                } else {
                    out.push_str(&"\n".repeat(blank_lines));
                }
                out.push_str(strip_comment(&content));
            }
            Ok(out)
        }

        /// Join following lines until flow brackets balance.
        fn gather_flow(&mut self, first: &str) -> Result<String, String> {
            let mut text = first.to_string();
            while flow_unbalanced(&text) {
                if self.pos >= self.lines.len() {
                    return Err("yaml: unexpected end of input".into());
                }
                text.push('\n');
                text.push_str(&self.lines[self.pos]);
                self.pos += 1;
            }
            Ok(text)
        }

        /// Join following lines until the quoted scalar closes.
        fn gather_quoted(&mut self, first: &str) -> Result<String, String> {
            let mut text = first.to_string();
            loop {
                let chars: Vec<char> = text.chars().collect();
                match decode_quoted(&chars, 0) {
                    Ok(_) => return Ok(text),
                    Err(message) if message.contains("unterminated") => {
                        if self.pos >= self.lines.len() {
                            return Err(message);
                        }
                        text.push('\n');
                        text.push_str(&self.lines[self.pos]);
                        self.pos += 1;
                    }
                    Err(message) => return Err(message),
                }
            }
        }

        fn block_scalar(&mut self, header: &str, parent: i32) -> Result<Value, String> {
            let folded = header.starts_with('>');
            let mut chomping = ' ';
            let mut explicit_indent = None;
            for c in header[1..].chars() {
                match c {
                    '+' | '-' => chomping = c,
                    '1'..='9' => explicit_indent = Some(c as usize - '0' as usize),
                    ' ' | '\t' => break,
                    '#' => break,
                    _ => {
                        return Err("yaml: did not find expected comment or line break".to_string());
                    }
                }
            }
            if !strip_comment(header[1..].trim_start_matches([
                '+', '-', '1', '2', '3', '4', '5', '6', '7', '8', '9', ' ', '\t',
            ]))
            .is_empty()
            {
                return Err("yaml: did not find expected comment or line break".into());
            }
            let block_indent = match explicit_indent {
                Some(digit) => (parent.max(0) as usize) + digit,
                None => {
                    // Auto-detect from the first non-blank line.
                    let mut detected = None;
                    for index in self.pos..self.lines.len() {
                        let raw = &self.lines[index];
                        if raw.trim().is_empty() {
                            continue;
                        }
                        let (indent, _) =
                            indent_and_content(raw).map_err(|message| self.err(index, &message))?;
                        if indent as i32 > parent {
                            detected = Some(indent);
                        }
                        break;
                    }
                    match detected {
                        Some(indent) => indent,
                        None => {
                            // Empty scalar; still consume blank lines
                            // for keep chomping.
                            let mut blanks = 0;
                            while self.pos < self.lines.len()
                                && self.lines[self.pos].trim().is_empty()
                            {
                                blanks += 1;
                                self.pos += 1;
                            }
                            return Ok(Value::String(match chomping {
                                '+' => "\n".repeat(blanks),
                                _ => String::new(),
                            }));
                        }
                    }
                }
            };
            let mut lines: Vec<String> = Vec::new();
            while self.pos < self.lines.len() {
                let raw = self.lines[self.pos].clone();
                if raw.trim().is_empty() {
                    lines.push(String::new());
                    self.pos += 1;
                    continue;
                }
                let (indent, _) =
                    indent_and_content(&raw).map_err(|message| self.err(self.pos, &message))?;
                if indent < block_indent {
                    break;
                }
                lines.push(raw[block_indent..].to_string());
                self.pos += 1;
            }
            Ok(Value::String(render_block_scalar(&lines, folded, chomping)))
        }
    }

    fn render_block_scalar(lines: &[String], folded: bool, chomping: char) -> String {
        let trailing_blanks = lines
            .iter()
            .rev()
            .take_while(|line| line.is_empty())
            .count();
        let core = &lines[..lines.len() - trailing_blanks];
        if core.is_empty() {
            return match chomping {
                '+' => "\n".repeat(lines.len()),
                _ => String::new(),
            };
        }
        let mut body = String::new();
        if folded {
            let mut index = 0;
            while index < core.len() {
                let line = &core[index];
                if line.is_empty() {
                    // A run of blank lines becomes that many breaks
                    // (the break ending the previous line is the
                    // first of them).
                    let mut blanks = 0;
                    while index < core.len() && core[index].is_empty() {
                        blanks += 1;
                        index += 1;
                    }
                    body.push_str(&"\n".repeat(blanks));
                    continue;
                }
                if !body.is_empty() && !body.ends_with('\n') {
                    let more_indented = line.starts_with(' ') || core[index - 1].starts_with(' ');
                    body.push(if more_indented { '\n' } else { ' ' });
                }
                body.push_str(line);
                index += 1;
            }
        } else {
            body = core.join("\n");
        }
        body.push_str(&"\n".repeat(1 + trailing_blanks));
        match chomping {
            '-' => body.trim_end_matches('\n').to_string(),
            '+' => body,
            _ => {
                let trimmed = body.trim_end_matches('\n');
                format!("{trimmed}\n")
            }
        }
    }

    fn is_block_scalar_header(text: &str) -> bool {
        let mut chars = text.chars();
        matches!(chars.next(), Some('|' | '>'))
            && matches!(
                chars.next(),
                None | Some('+' | '-' | '1'..='9' | ' ' | '\t' | '#')
            )
    }

    /// Split leading `&anchor` / `!tag` properties from a node.
    fn strip_anchor_tag(text: &str) -> (Option<String>, Option<String>, &str) {
        let mut anchor = None;
        let mut tag = None;
        let mut rest = text.trim_start_matches([' ', '\t']);
        loop {
            if let Some(after) = rest.strip_prefix('&') {
                let name: String = after
                    .chars()
                    .take_while(|c| !matches!(c, ' ' | '\t' | '[' | ']' | '{' | '}' | ','))
                    .collect();
                if name.is_empty() {
                    break;
                }
                rest = after[name.len()..].trim_start_matches([' ', '\t']);
                anchor = Some(name);
            } else if rest.starts_with('!') {
                let token: String = if rest.starts_with("!<") {
                    match rest.find('>') {
                        Some(end) => rest[..=end].to_string(),
                        None => break,
                    }
                } else {
                    rest.chars()
                        .take_while(|c| !matches!(c, ' ' | '\t' | '[' | ']' | '{' | '}' | ','))
                        .collect()
                };
                // A bare "!" is the non-specific tag; "!foo" with no
                // following node is a tag on a null node in YAML.
                rest = rest[token.len()..].trim_start_matches([' ', '\t']);
                tag = Some(token);
            } else {
                break;
            }
        }
        (anchor, tag, rest)
    }

    /// Byte index of the `:` separating a mapping key, if the text
    /// starts a mapping entry.
    fn find_mapping_colon(text: &str) -> Option<usize> {
        let text = text.trim_start_matches([' ', '\t']);
        if text.starts_with(':') {
            return None;
        }
        // Skip anchor/tag properties on the key.
        let (_, _, rest) = strip_anchor_tag(text);
        let offset = text.len() - rest.len();
        let text = rest;
        if text.starts_with('"') || text.starts_with('\'') {
            let chars: Vec<char> = text.chars().collect();
            let (_, end) = decode_quoted(&chars, 0).ok()?;
            let byte_end: usize = chars[..end].iter().map(|c| c.len_utf8()).sum();
            let after = &text[byte_end..];
            let skipped = after.len() - after.trim_start_matches([' ', '\t']).len();
            let after = &after[skipped..];
            if after.starts_with(':')
                && matches!(after[1..].chars().next(), None | Some(' ' | '\t'))
            {
                return Some(offset + byte_end + skipped);
            }
            return None;
        }
        if text.starts_with('[') || text.starts_with('{') {
            // Complex key: only a mapping if a colon follows the
            // balanced flow node.
            let mut depth = 0i32;
            let mut chars = text.char_indices().peekable();
            while let Some((index, c)) = chars.next() {
                match c {
                    '[' | '{' => depth += 1,
                    ']' | '}' => {
                        depth -= 1;
                        if depth == 0 {
                            let after = &text[index + c.len_utf8()..];
                            let skipped = after.len() - after.trim_start_matches([' ', '\t']).len();
                            let after = &after[skipped..];
                            if after.starts_with(':')
                                && matches!(after[1..].chars().next(), None | Some(' ' | '\t'))
                            {
                                return Some(offset + index + c.len_utf8() + skipped);
                            }
                            return None;
                        }
                    }
                    '"' | '\'' => {
                        // Skip quoted span.
                        let quote = c;
                        for (_, inner) in chars.by_ref() {
                            if inner == quote {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            return None;
        }
        let mut depth = 0i32;
        let bytes = text.as_bytes();
        for (index, &byte) in bytes.iter().enumerate() {
            match byte {
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth -= 1,
                b'#' if index > 0 && (bytes[index - 1] == b' ' || bytes[index - 1] == b'\t') => {
                    return None;
                }
                b':' if depth == 0
                    && matches!(bytes.get(index + 1), None | Some(b' ') | Some(b'\t')) =>
                {
                    return Some(offset + index);
                }
                _ => {}
            }
        }
        None
    }

    fn flow_unbalanced(text: &str) -> bool {
        let mut depth = 0i32;
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                '"' | '\'' => {
                    let quote = c;
                    let mut closed = false;
                    while let Some(inner) = chars.next() {
                        if quote == '"' && inner == '\\' {
                            chars.next();
                        } else if inner == quote {
                            if quote == '\'' && chars.peek() == Some(&'\'') {
                                chars.next();
                            } else {
                                closed = true;
                                break;
                            }
                        }
                    }
                    if !closed {
                        return true;
                    }
                }
                '#' => {
                    for inner in chars.by_ref() {
                        if inner == '\n' {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        depth > 0
    }

    fn insert_entry(
        explicit: &mut Map<String, Value>,
        merges: &mut Vec<Value>,
        key: Value,
        value: Value,
        merge: bool,
    ) -> Result<(), String> {
        // Only a plain `<<` key merges; quoted '<<' is literal, so
        // callers report whether the key was plain.
        if merge {
            merges.push(value);
            return Ok(());
        }
        let key = key_to_string(&key)?;
        explicit.insert(key, value);
        Ok(())
    }

    fn combine_mapping(explicit: Map<String, Value>, merges: Vec<Value>) -> Result<Value, String> {
        let mut result = Map::new();
        // Earlier merge sources win over later ones; explicit keys
        // win over all merged keys.
        for source in merges.iter().rev() {
            apply_merge(&mut result, source)?;
        }
        for (key, value) in explicit {
            result.insert(key, value);
        }
        Ok(Value::Object(result))
    }

    fn apply_merge(result: &mut Map<String, Value>, source: &Value) -> Result<(), String> {
        match source {
            Value::Object(map) => {
                for (key, value) in map {
                    result.insert(key.clone(), value.clone());
                }
                Ok(())
            }
            Value::Array(items) => {
                for item in items.iter().rev() {
                    apply_merge(result, item)?;
                }
                Ok(())
            }
            Value::Null => Ok(()),
            _ => Err("yaml: merge key value must be a mapping".into()),
        }
    }

    fn key_to_string(key: &Value) -> Result<String, String> {
        match key {
            Value::String(s) => Ok(s.clone()),
            Value::Bool(b) => Ok(b.to_string()),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(i.to_string())
                } else if let Some(u) = n.as_u64() {
                    Ok(u.to_string())
                } else if let Some(f) = n.as_f64() {
                    Ok(format_float_key(f))
                } else {
                    Ok(n.to_string())
                }
            }
            Value::Null => Err("Unsupported map key of type: %!s(<nil>), key: <nil>".into()),
            Value::Array(_) => Err("yaml: invalid map key: sequence".into()),
            Value::Object(_) => Err("yaml: invalid map key: mapping".into()),
        }
    }

    /// Go strconv.FormatFloat(f, 'g', -1, 64) approximation.
    fn format_float_key(f: f64) -> String {
        if f != 0.0 && (f.abs() >= 1e21 || f.abs() < 1e-4) {
            let text = format!("{f:e}");
            let (mantissa, exponent) = text.split_once('e').unwrap();
            let exponent: i32 = exponent.parse().unwrap_or(0);
            format!("{mantissa}e{exponent:+03}")
        } else {
            format!("{f}")
        }
    }

    /// Decode a quoted scalar starting at `start`; returns the
    /// string and the char index just past the closing quote.
    fn decode_quoted(chars: &[char], start: usize) -> Result<(String, usize), String> {
        let quote = chars[start];
        let mut out = String::new();
        let mut index = start + 1;
        loop {
            let Some(&c) = chars.get(index) else {
                return Err(
                    "yaml: found unexpected end of stream (unterminated quoted scalar)".into(),
                );
            };
            match c {
                _ if c == quote => {
                    if quote == '\'' && chars.get(index + 1) == Some(&'\'') {
                        out.push('\'');
                        index += 2;
                    } else {
                        return Ok((out, index + 1));
                    }
                }
                '\\' if quote == '"' => {
                    index += 1;
                    let Some(&esc) = chars.get(index) else {
                        return Err("yaml: unterminated quoted scalar".into());
                    };
                    index += 1;
                    match esc {
                        '\n' => {
                            // Escaped line break: continuation.
                            while matches!(chars.get(index), Some(' ' | '\t')) {
                                index += 1;
                            }
                        }
                        '0' => out.push('\0'),
                        'a' => out.push('\u{7}'),
                        'b' => out.push('\u{8}'),
                        't' | '\t' => out.push('\t'),
                        'n' => out.push('\n'),
                        'v' => out.push('\u{b}'),
                        'f' => out.push('\u{c}'),
                        'r' => out.push('\r'),
                        'e' => out.push('\u{1b}'),
                        ' ' => out.push(' '),
                        '"' => out.push('"'),
                        '/' => out.push('/'),
                        '\\' => out.push('\\'),
                        'N' => out.push('\u{85}'),
                        '_' => out.push('\u{a0}'),
                        'L' => out.push('\u{2028}'),
                        'P' => out.push('\u{2029}'),
                        'x' | 'u' | 'U' => {
                            let digits = match esc {
                                'x' => 2,
                                'u' => 4,
                                _ => 8,
                            };
                            let mut code = 0u32;
                            for _ in 0..digits {
                                let digit = chars
                                    .get(index)
                                    .and_then(|c| c.to_digit(16))
                                    .ok_or("yaml: invalid escape sequence")?;
                                code = code * 16 + digit;
                                index += 1;
                            }
                            out.push(char::from_u32(code).ok_or("yaml: invalid escape sequence")?);
                        }
                        _ => return Err(format!("yaml: unknown escape character '{esc}'")),
                    }
                }
                '\n' => {
                    // Line folding inside quoted scalars.
                    while out.ends_with(' ') || out.ends_with('\t') {
                        out.pop();
                    }
                    let mut breaks = 0;
                    while matches!(chars.get(index), Some(' ' | '\t' | '\r' | '\n')) {
                        if chars[index] == '\n' {
                            breaks += 1;
                        }
                        index += 1;
                    }
                    if chars.get(index) == Some(&quote) {
                        // Trailing break before the closing quote.
                    } else if breaks == 1 {
                        out.push(' ');
                    } else if breaks > 1 {
                        out.push_str(&"\n".repeat(breaks - 1));
                    }
                }
                _ => {
                    out.push(c);
                    index += 1;
                }
            }
        }
    }

    fn apply_tag(tag: Option<&str>, text: &str, quoted: bool) -> Result<Value, String> {
        match tag {
            Some("!!str") | Some("!<tag:yaml.org,2002:str>") => Ok(Value::String(text.to_string())),
            Some("!!int") => {
                parse_int(text).ok_or_else(|| format!("yaml: invalid !!int value '{text}'"))
            }
            Some("!!float") => {
                parse_float(text).ok_or_else(|| format!("yaml: invalid !!float value '{text}'"))?
            }
            Some("!!bool") => parse_bool(text)
                .map(Value::Bool)
                .ok_or_else(|| format!("yaml: invalid !!bool value '{text}'")),
            Some("!!null") => Ok(Value::Null),
            Some("!!binary") => {
                let bytes = decode_base64(text)
                    .ok_or_else(|| "yaml: invalid !!binary value".to_string())?;
                Ok(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
            }
            Some("!!timestamp") => Ok(Value::String(text.to_string())),
            _ if quoted => Ok(Value::String(text.to_string())),
            _ => resolve_plain(text),
        }
    }

    fn parse_bool(text: &str) -> Option<bool> {
        match text {
            "y" | "Y" | "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
                Some(true)
            }
            "n" | "N" | "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off"
            | "OFF" => Some(false),
            _ => None,
        }
    }

    fn resolve_plain(text: &str) -> Result<Value, String> {
        match text {
            "" | "~" | "null" | "Null" | "NULL" => return Ok(Value::Null),
            _ => {}
        }
        if let Some(b) = parse_bool(text) {
            return Ok(Value::Bool(b));
        }
        if let Some(value) = parse_int(text) {
            return Ok(value);
        }
        if let Some(value) = parse_float(text) {
            return value;
        }
        Ok(Value::String(text.to_string()))
    }

    fn parse_int(text: &str) -> Option<Value> {
        let (negative, rest) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        let (digits, radix) = if let Some(hex) = rest.strip_prefix("0x") {
            (hex, 16)
        } else if let Some(oct) = rest.strip_prefix("0o") {
            (oct, 8)
        } else if let Some(bin) = rest.strip_prefix("0b") {
            (bin, 2)
        } else if rest.len() > 1
            && rest.starts_with('0')
            && rest.chars().all(|c| matches!(c, '0'..='7' | '_'))
        {
            (rest, 8)
        } else {
            (rest, 10)
        };
        if digits.is_empty()
            || !digits.chars().all(|c| c == '_' || c.is_digit(radix))
            || !digits.chars().any(|c| c.is_digit(radix))
        {
            return None;
        }
        let mut magnitude: u128 = 0;
        let mut overflow = false;
        let mut approx: f64 = 0.0;
        for c in digits.chars() {
            if c == '_' {
                continue;
            }
            let digit = c.to_digit(radix).unwrap() as u128;
            approx = approx * radix as f64 + digit as f64;
            match magnitude
                .checked_mul(radix as u128)
                .and_then(|m| m.checked_add(digit))
            {
                Some(value) => magnitude = value,
                None => overflow = true,
            }
        }
        if overflow {
            return serde_json::Number::from_f64(if negative { -approx } else { approx })
                .map(Value::Number);
        }
        if negative {
            if magnitude <= (i64::MAX as u128) + 1 {
                Some(Value::from(-(magnitude as i128) as i64))
            } else {
                serde_json::Number::from_f64(-(magnitude as f64)).map(Value::Number)
            }
        } else if magnitude <= i64::MAX as u128 {
            Some(Value::from(magnitude as i64))
        } else if magnitude <= u64::MAX as u128 {
            Some(Value::from(magnitude as u64))
        } else {
            serde_json::Number::from_f64(magnitude as f64).map(Value::Number)
        }
    }

    fn parse_float(text: &str) -> Option<Result<Value, String>> {
        let (negative, rest) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        match rest {
            ".inf" | ".Inf" | ".INF" => {
                return Some(Err(format!(
                    "json: unsupported value: {}Inf",
                    if negative { "-" } else { "+" }
                )));
            }
            ".nan" | ".Nan" | ".NAN" => {
                return Some(Err("json: unsupported value: NaN".into()));
            }
            _ => {}
        }
        // [0-9][0-9_]*(\.[0-9_]*)?([eE][+-]?[0-9]+)? | \.[0-9]+(exp)?
        let (mantissa, exponent) = match rest.find(['e', 'E']) {
            Some(index) => (&rest[..index], Some(&rest[index + 1..])),
            None => (rest, None),
        };
        if let Some(exponent) = exponent {
            let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
            if exponent.is_empty() || !exponent.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((int_part, frac_part)) => (int_part, Some(frac_part)),
            None => (mantissa, None),
        };
        if frac_part.is_none() && exponent.is_none() {
            return None;
        }
        let valid_part = |part: &str| part.chars().all(|c| c.is_ascii_digit() || c == '_');
        if !valid_part(int_part) || !frac_part.is_none_or(valid_part) {
            return None;
        }
        let has_digit = int_part.chars().any(|c| c.is_ascii_digit())
            || frac_part.is_some_and(|part| part.chars().any(|c| c.is_ascii_digit()));
        if !has_digit {
            return None;
        }
        let cleaned: String = text.chars().filter(|c| *c != '_').collect();
        match cleaned.parse::<f64>() {
            Ok(value) => Some(
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or_else(|| "json: unsupported value: +Inf".to_string()),
            ),
            Err(_) => None,
        }
    }

    fn decode_base64(text: &str) -> Option<Vec<u8>> {
        let mut values = Vec::new();
        for c in text.chars() {
            if c.is_whitespace() {
                continue;
            }
            let value = match c {
                'A'..='Z' => c as u8 - b'A',
                'a'..='z' => c as u8 - b'a' + 26,
                '0'..='9' => c as u8 - b'0' + 52,
                '+' => 62,
                '/' => 63,
                '=' => break,
                _ => return None,
            };
            values.push(value);
        }
        let mut out = Vec::new();
        for chunk in values.chunks(4) {
            if chunk.len() < 2 {
                return None;
            }
            let n = chunk
                .iter()
                .fold(0u32, |acc, &value| (acc << 6) | value as u32)
                << (6 * (4 - chunk.len()));
            out.push((n >> 16) as u8);
            if chunk.len() > 2 {
                out.push((n >> 8) as u8);
            }
            if chunk.len() > 3 {
                out.push(n as u8);
            }
        }
        Some(out)
    }

    /// Flow collections ([...], {...}) possibly spanning lines.
    struct FlowParser<'a> {
        chars: Vec<char>,
        pos: usize,
        anchors: &'a mut HashMap<String, Value>,
    }

    impl<'a> FlowParser<'a> {
        fn new(text: &str, anchors: &'a mut HashMap<String, Value>) -> Self {
            Self {
                chars: text.chars().collect(),
                pos: 0,
                anchors,
            }
        }

        fn peek(&self) -> Option<char> {
            self.chars.get(self.pos).copied()
        }

        fn skip_ws(&mut self) {
            loop {
                match self.peek() {
                    Some(' ' | '\t' | '\n' | '\r') => self.pos += 1,
                    Some('#') => {
                        while let Some(c) = self.peek() {
                            if c == '\n' {
                                break;
                            }
                            self.pos += 1;
                        }
                    }
                    _ => break,
                }
            }
        }

        fn finish(&mut self) -> Result<(), String> {
            self.skip_ws();
            if self.pos < self.chars.len() {
                Err("yaml: did not find expected node content".into())
            } else {
                Ok(())
            }
        }

        fn parse_value(&mut self, allow_pair: bool) -> Result<Value, String> {
            self.skip_ws();
            let mut anchor = None;
            let mut tag = None;
            loop {
                match self.peek() {
                    Some('&') => {
                        self.pos += 1;
                        anchor = Some(self.read_token());
                        self.skip_ws();
                    }
                    Some('!') => {
                        tag = Some(self.read_token());
                        self.skip_ws();
                    }
                    _ => break,
                }
            }
            let mut plain_merge_key = false;
            let value = match self.peek() {
                None | Some(',' | ']' | '}') => Value::Null,
                Some('[') => self.parse_sequence()?,
                Some('{') => self.parse_mapping()?,
                Some('"') | Some('\'') => {
                    let (decoded, end) = decode_quoted(&self.chars, self.pos)?;
                    self.pos = end;
                    apply_tag(tag.as_deref(), &decoded, true)?
                }
                Some('*') => {
                    self.pos += 1;
                    let name = self.read_token();
                    self.anchors
                        .get(&name)
                        .cloned()
                        .ok_or_else(|| format!("yaml: unknown anchor '{name}' referenced"))?
                }
                Some(_) => {
                    let plain = self.read_plain();
                    plain_merge_key = plain == "<<" && tag.is_none();
                    apply_tag(tag.as_deref(), &plain, false)?
                }
            };
            if let Some(anchor) = anchor {
                self.anchors.insert(anchor, value.clone());
            }
            // A single-pair mapping inside a flow sequence: [k: v].
            if allow_pair {
                let saved = self.pos;
                self.skip_ws();
                if self.peek() == Some(':')
                    && matches!(
                        self.chars.get(self.pos + 1),
                        None | Some(' ' | '\t' | '\n' | ',' | ']' | '}')
                    )
                {
                    self.pos += 1;
                    self.skip_ws();
                    let pair_value = match self.peek() {
                        None | Some(',' | ']' | '}') => Value::Null,
                        _ => self.parse_value(false)?,
                    };
                    let mut explicit = Map::new();
                    let mut merges = Vec::new();
                    let merge = plain_merge_key;
                    insert_entry(&mut explicit, &mut merges, value, pair_value, merge)?;
                    return combine_mapping(explicit, merges);
                }
                self.pos = saved;
            }
            Ok(value)
        }

        fn read_token(&mut self) -> String {
            let start = self.pos;
            if self.chars[start..].starts_with(&['!', '<']) {
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == '>' {
                        break;
                    }
                }
            } else {
                while let Some(c) = self.peek() {
                    if matches!(c, ' ' | '\t' | '\n' | '[' | ']' | '{' | '}' | ',') {
                        break;
                    }
                    self.pos += 1;
                }
            }
            self.chars[start..self.pos].iter().collect()
        }

        fn read_plain(&mut self) -> String {
            let mut out = String::new();
            loop {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if matches!(c, ',' | '[' | ']' | '{' | '}' | '\n') {
                        break;
                    }
                    if c == ':'
                        && matches!(
                            self.chars.get(self.pos + 1),
                            None | Some(' ' | '\t' | '\n' | ',' | ']' | '}')
                        )
                    {
                        break;
                    }
                    if c == '#'
                        && self.pos > start
                        && matches!(self.chars[self.pos - 1], ' ' | '\t')
                    {
                        break;
                    }
                    self.pos += 1;
                }
                out.push_str(
                    self.chars[start..self.pos]
                        .iter()
                        .collect::<String>()
                        .trim_end(),
                );
                if self.peek() != Some('\n') {
                    break;
                }
                // Multiline plain scalar in flow: fold unless the
                // next token ends the scalar.
                let saved = self.pos;
                self.skip_ws();
                match self.peek() {
                    None | Some(',' | ']' | '}' | ':') => {
                        self.pos = saved;
                        break;
                    }
                    _ => out.push(' '),
                }
            }
            out.trim().to_string()
        }

        fn parse_sequence(&mut self) -> Result<Value, String> {
            self.pos += 1; // [
            let mut items = Vec::new();
            loop {
                self.skip_ws();
                match self.peek() {
                    Some(']') => {
                        self.pos += 1;
                        return Ok(Value::Array(items));
                    }
                    None => return Err("yaml: unexpected end of input".into()),
                    _ => {
                        items.push(self.parse_value(true)?);
                        self.skip_ws();
                        match self.peek() {
                            Some(',') => self.pos += 1,
                            Some(']') => {}
                            _ => {
                                return Err("yaml: did not find expected ',' or ']'".into());
                            }
                        }
                    }
                }
            }
        }

        fn parse_mapping(&mut self) -> Result<Value, String> {
            self.pos += 1; // {
            let mut explicit = Map::new();
            let mut merges = Vec::new();
            loop {
                self.skip_ws();
                match self.peek() {
                    Some('}') => {
                        self.pos += 1;
                        return combine_mapping(explicit, merges);
                    }
                    None => return Err("yaml: unexpected end of input".into()),
                    Some('?')
                        if matches!(self.chars.get(self.pos + 1), Some(' ' | '\t' | '\n')) =>
                    {
                        self.pos += 1;
                    }
                    _ => {}
                }
                let merge = self.chars[self.pos..].starts_with(&['<', '<'])
                    && matches!(self.chars.get(self.pos + 2), Some(' ' | '\t' | '\n' | ':'));
                let key = self.parse_value(false)?;
                self.skip_ws();
                let value = if self.peek() == Some(':')
                    && matches!(
                        self.chars.get(self.pos + 1),
                        None | Some(' ' | '\t' | '\n' | ',' | ']' | '}')
                    ) {
                    self.pos += 1;
                    self.skip_ws();
                    match self.peek() {
                        None | Some(',' | '}') => Value::Null,
                        _ => self.parse_value(false)?,
                    }
                } else {
                    Value::Null
                };
                insert_entry(&mut explicit, &mut merges, key, value, merge)?;
                self.skip_ws();
                match self.peek() {
                    Some(',') => self.pos += 1,
                    Some('}') => {}
                    _ => return Err("yaml: did not find expected ',' or '}'".into()),
                }
            }
        }
    }
}

#[cfg(test)]
mod yaml_tests {
    use super::yaml;
    use serde_json::{Value, json};

    fn parse(text: &str) -> Value {
        yaml::parse(text.as_bytes()).expect("valid yaml")
    }

    #[test]
    fn block_mapping_and_sequence() {
        let value = parse(
            "log:\n  loglevel: warning\ninbounds:\n  - port: 1080\n    protocol: socks\n    settings:\n      udp: true\n  - port: 8080\n    protocol: http\noutbounds:\n- protocol: freedom\n",
        );
        assert_eq!(value["log"]["loglevel"], "warning");
        assert_eq!(value["inbounds"][0]["port"], 1080);
        assert_eq!(value["inbounds"][0]["settings"]["udp"], true);
        assert_eq!(value["inbounds"][1]["protocol"], "http");
        assert_eq!(value["outbounds"][0]["protocol"], "freedom");
    }

    #[test]
    fn scalar_resolution_matches_yaml_v2() {
        let value = parse(
            "a: on\nb: off\nc: yes\nd: no\ne: y\nf: n\ng: True\nh: FALSE\ni: ~\nj: null\nk:\nl: 0x10\nm: 0o17\nn2: 017\no: 0b101\np: 1_000\nq: 1.5e3\nr: .5\ns: 08\nt: 2024-01-02\nu: 12:34:56\nv: +12\nw: -0x10\n",
        );
        assert_eq!(
            value,
            json!({"a": true, "b": false, "c": true, "d": false, "e": true,
                   "f": false, "g": true, "h": false, "i": null, "j": null,
                   "k": null, "l": 16, "m": 15, "n2": 15, "o": 5, "p": 1000,
                   "q": 1500.0, "r": 0.5, "s": 8, "t": "2024-01-02",
                   "u": "12:34:56", "v": 12, "w": -16})
        );
        // A bare `y` key is boolean true in yaml.v2.
        assert_eq!(parse("y: 1\n"), json!({"true": 1}));
        assert_eq!(
            parse("1: a\ntrue: b\n1.5: c\n0x10: d\n"),
            json!({"1": "a", "true": "b", "1.5": "c", "16": "d"})
        );
        assert!(yaml::parse(b"a: .inf\n").is_err());
        assert!(yaml::parse(b"a: .nan\n").is_err());
        assert!(yaml::parse(b"null: a\n").is_err());
    }

    #[test]
    fn quoted_plain_and_block_scalars() {
        let value = parse(
            "a: 'it''s'\nb: \"tab\\there\"\nc: plain # comment\nd: '#notcomment'\ne: http://example.com:8080/path\nf: |\n  line1\n  line2\ng: >\n  folded\n  text\n\nh: |-\n  x\n  y\ni: >-\n  x\n  y\n\n  z\nj: plain\n  continuation\nk: \"double\n  continuation\"\n",
        );
        assert_eq!(value["a"], "it's");
        assert_eq!(value["b"], "tab\there");
        assert_eq!(value["c"], "plain");
        assert_eq!(value["d"], "#notcomment");
        assert_eq!(value["e"], "http://example.com:8080/path");
        assert_eq!(value["f"], "line1\nline2\n");
        assert_eq!(value["g"], "folded text\n");
        assert_eq!(value["h"], "x\ny");
        assert_eq!(value["i"], "x y\nz");
        assert_eq!(value["j"], "plain continuation");
        assert_eq!(value["k"], "double continuation");
        assert_eq!(parse("a: |+\n  x\n\n\nb: 1\n")["a"], "x\n\n\n");
        assert_eq!(parse("a: |2\n   x\n")["a"], " x\n");
    }

    #[test]
    fn flow_collections() {
        let value = parse(
            "a: [1, two, {x: 3}, [4, 5]]\nb: {x: 1, z: [2, 3]}\nc: []\nd: {}\ne: [\n  1,\n  2,\n]\nf: [k: v]\n",
        );
        assert_eq!(value["a"], json!([1, "two", {"x": 3}, [4, 5]]));
        assert_eq!(value["b"], json!({"x": 1, "z": [2, 3]}));
        assert_eq!(value["c"], json!([]));
        assert_eq!(value["d"], json!({}));
        assert_eq!(value["e"], json!([1, 2]));
        assert_eq!(value["f"], json!([{"k": "v"}]));
    }

    #[test]
    fn anchors_aliases_and_merge_keys() {
        let value = parse(
            "base: &base\n  x: 1\n  z: 1\nother: &other {z: 2, w: 2}\nderived:\n  <<: [*base, *other]\n  z: 3\nlist: &list [1, 2]\ncopy: *list\nscalar: &s hello\nagain: *s\n",
        );
        assert_eq!(value["derived"], json!({"x": 1, "z": 3, "w": 2}));
        assert_eq!(value["copy"], json!([1, 2]));
        assert_eq!(value["again"], "hello");
        assert!(yaml::parse(b"a: *undef\n").is_err());
        // Quoted '<<' is a literal key.
        assert_eq!(parse("'<<': 1\n"), json!({"<<": 1}));
    }

    #[test]
    fn tags_documents_and_comments() {
        assert_eq!(
            parse("a: !!str 123\nb: !custom hi\nc: !!int \"42\"\n"),
            json!({"a": "123", "b": "hi", "c": 42})
        );
        assert_eq!(parse("%YAML 1.1\n---\na: 1\n---\nb: 2\n"), json!({"a": 1}));
        assert_eq!(parse("--- {a: 1}\n"), json!({"a": 1}));
        assert_eq!(parse("a: 1\n...\nb: 2\n"), json!({"a": 1}));
        assert_eq!(parse(""), Value::Null);
        assert_eq!(parse("# only a comment\n"), Value::Null);
        assert_eq!(parse("- a\n- b\n"), json!(["a", "b"]));
        assert_eq!(parse("? complex\n: value\n"), json!({"complex": "value"}));
        assert_eq!(parse("a: 1\na: 2\n"), json!({"a": 2}));
        assert!(yaml::parse(b"\ta: 1\n").is_err());
        assert!(yaml::parse(b"? [complex, key]\n: value\n").is_err());
    }

    #[test]
    fn nested_sequences_and_indentless() {
        let value = parse("- - nested\n  - seq\n- name: a\n  ports:\n  - 1\n  - 2\n- name: b\n");
        assert_eq!(value[0], json!(["nested", "seq"]));
        assert_eq!(value[1]["ports"], json!([1, 2]));
        assert_eq!(value[2]["name"], "b");
    }

    #[test]
    fn decode_yaml_config_end_to_end() {
        let config = super::decode_yaml_config(
            b"log:\n  loglevel: warning\ninbounds:\n  - port: 1080\n    protocol: socks\noutbounds:\n  - protocol: freedom\n    tag: direct\n",
        )
        .expect("valid yaml config");
        assert_eq!(config.log.unwrap().loglevel.as_deref(), Some("warning"));
        assert_eq!(config.inbounds.len(), 1);
        assert_eq!(config.outbounds.len(), 1);
        assert!(super::decode_yaml_config(b"inbounds: [").is_err());
    }
}
