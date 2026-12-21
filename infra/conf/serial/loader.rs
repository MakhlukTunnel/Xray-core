use crate::common::errors::{Error, Result};
use crate::infra::conf::Config;
use serde_json::{Map, Value};
use std::fs;
use std::path::Path;

pub fn load_config_file<P: AsRef<Path>>(path: P) -> Result<String> {
    fs::read_to_string(path).map_err(Error::Io)
}

/// Go `platform.UseStrictJSON`: env `xray.json.strict=true` (or the
/// normalized `XRAY_JSON_STRICT=true`) disables the comment-stripping
/// reader for JSON configs.
pub fn use_strict_json() -> bool {
    crate::common::platform::EnvFlag::new("xray.json.strict").get_value(|| String::new()) == "true"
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
    let filtered = super::super::json::reader::filter_comments(data);
    serde_json::from_slice(&filtered).map_err(|err| json_error(&filtered, err))
}

/// Port of `DecodeJSONConfigStrict`.
pub fn decode_json_config_strict(data: &[u8]) -> Result<Config> {
    serde_json::from_slice(data)
        .map_err(|err| Error::Message(format!("failed to parse remote JSON config > {err}")))
}

fn yaml_to_json(value: serde_yaml::Value) -> Result<Value> {
    Ok(match value {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(b) => Value::Bool(b),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::from(i)
            } else if let Some(u) = n.as_u64() {
                Value::from(u)
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        serde_yaml::Value::String(s) => Value::String(s),
        serde_yaml::Value::Sequence(items) => Value::Array(
            items
                .into_iter()
                .map(yaml_to_json)
                .collect::<Result<Vec<_>>>()?,
        ),
        serde_yaml::Value::Mapping(map) => {
            let mut object = Map::new();
            for (key, value) in map {
                let key = match key {
                    serde_yaml::Value::String(s) => s,
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    serde_yaml::Value::Number(n) => n.to_string(),
                    other => {
                        return Err(Error::Message(format!(
                            "failed to convert yaml to json > unsupported mapping key: {other:?}"
                        )));
                    }
                };
                object.insert(key, yaml_to_json(value)?);
            }
            Value::Object(object)
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json(tagged.value)?,
    })
}

/// Port of `DecodeYAMLConfig`: YAML is converted to JSON first
/// (ghodss/yaml in Go), then decoded as JSON config.
pub fn decode_yaml_config(data: &[u8]) -> Result<Config> {
    let value: serde_yaml::Value = serde_yaml::from_slice(data)
        .map_err(|err| Error::Message(format!("failed to convert yaml to json > {err}")))?;
    let json = yaml_to_json(value)?;
    let bytes = serde_json::to_vec(&json)
        .map_err(|err| Error::Message(format!("failed to convert yaml to json > {err}")))?;
    decode_json_config(&bytes)
}

/// Port of `DecodeTOMLConfig`: TOML is converted to a map, marshaled to
/// JSON, then decoded as JSON config (pelletier/go-toml in Go).
pub fn decode_toml_config(data: &[u8]) -> Result<Config> {
    let text = std::str::from_utf8(data)
        .map_err(|err| Error::Message(format!("failed to convert toml to map > {err}")))?;
    let value = toml::parse(text)
        .map_err(|err| Error::Message(format!("failed to convert toml to map > {err}")))?;
    let bytes = serde_json::to_vec(&value)
        .map_err(|err| Error::Message(format!("failed to convert map to json > {err}")))?;
    decode_json_config(&bytes)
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
            if let Ok(float) = cleaned.parse::<f64>() {
                if cleaned.contains(['.', 'e', 'E']) {
                    return serde_json::Number::from_f64(float)
                        .map(Value::Number)
                        .ok_or_else(|| self.err("invalid float"));
                }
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
