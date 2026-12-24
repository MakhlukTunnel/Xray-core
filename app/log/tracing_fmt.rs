//! Direct `tracing` subscriber replacing `tracing-subscriber`'s
//! `fmt` + `EnvFilter` surface as used here:
//!
//! * Filter directives: `level`, `target`, `target=level`,
//!   `target[span]`, `target[span{field=value}]=level`,
//!   `[{field=/regex/}]`, comma-separated. A bare target means
//!   `trace`, `-` in a target matches `_`, the most specific
//!   (longest-target) static directive decides, and dynamic
//!   span/field directives enable matching events inside the span.
//! * `RUST_LOG` handling mirrors `EnvFilter::try_from_default_env`
//!   (unset or invalid falls back) and `from_default_env` (lossy,
//!   `error` default), and `EnvFilter::new` (lossy, `error`
//!   default when nothing valid remains).
//! * Format mirrors the default `fmt` format without ANSI (the
//!   `ansi` feature was off): `TIMESTAMP LEVEL target: span{..}:
//!   message key=value`, timestamp in UTC RFC 3339 with
//!   microseconds, level right-aligned to 5 chars.

use std::collections::HashMap;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

/// Level filter values: 0 = off, 1 = error .. 5 = trace.
type LevelFilter = u8;
const OFF: LevelFilter = 0;
const ERROR: LevelFilter = 1;
const TRACE: LevelFilter = 5;

fn level_value(level: &Level) -> LevelFilter {
    match *level {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        Level::TRACE => 5,
    }
}

fn parse_level(text: &str) -> Option<LevelFilter> {
    match text.to_ascii_lowercase().as_str() {
        "off" | "0" => Some(0),
        "error" | "1" => Some(1),
        "warn" | "2" => Some(2),
        "info" | "3" => Some(3),
        "debug" | "4" => Some(4),
        "trace" | "5" => Some(5),
        _ => None,
    }
}

#[derive(Debug, Clone)]
enum FieldValue {
    /// Exact match against the recorded value's debug form.
    Exact(String),
    /// Regular expression matched against the debug form.
    Regex(regex::Regex),
}

#[derive(Debug, Clone)]
struct FieldMatch {
    name: String,
    value: Option<FieldValue>,
}

#[derive(Debug, Clone)]
struct Directive {
    target: Option<String>,
    span: Option<String>,
    fields: Vec<FieldMatch>,
    level: LevelFilter,
}

impl Directive {
    fn is_dynamic(&self) -> bool {
        self.span.is_some() || self.fields.iter().any(|field| field.value.is_some())
    }
    fn specificity(&self) -> (usize, bool, usize) {
        (
            self.target.as_ref().map_or(0, String::len),
            self.span.is_some(),
            self.fields.len(),
        )
    }
    fn target_matches(&self, target: &str) -> bool {
        self.target
            .as_ref()
            .is_none_or(|prefix| target.starts_with(prefix.as_str()))
    }
}

fn valid_name(text: &str, allow_colon: bool) -> bool {
    !text.is_empty()
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || c == '_'
                || c == '-'
                || c == '.'
                || (allow_colon && c == ':')
        })
}

/// Split on commas that are not inside `[]`, `{}`, quotes, or a
/// `/regex/` field value.
fn split_directives(spec: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut in_quote = false;
    let mut in_regex = false;
    let mut escaped = false;
    for c in spec.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quote || in_regex => {
                current.push(c);
                escaped = true;
            }
            '"' if !in_regex => {
                in_quote = !in_quote;
                current.push(c);
            }
            '/' if !in_quote && (in_regex || current.trim_end().ends_with('=')) => {
                in_regex = !in_regex;
                current.push(c);
            }
            '[' | '{' if !in_quote && !in_regex => {
                depth += 1;
                current.push(c);
            }
            ']' | '}' if !in_quote && !in_regex => {
                depth -= 1;
                current.push(c);
            }
            ',' if !in_quote && !in_regex && depth <= 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    parts.push(current);
    parts
}

fn parse_field_match(text: &str) -> Option<FieldMatch> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    match text.split_once('=') {
        None => {
            if valid_name(text, false) {
                Some(FieldMatch {
                    name: text.to_string(),
                    value: None,
                })
            } else {
                None
            }
        }
        Some((name, value)) => {
            let name = name.trim();
            let value = value.trim();
            if !valid_name(name, false) || value.is_empty() {
                return None;
            }
            let parsed = if value.len() >= 2 && value.starts_with('/') && value.ends_with('/') {
                FieldValue::Regex(regex::Regex::new(&value[1..value.len() - 1]).ok()?)
            } else if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                FieldValue::Exact(value[1..value.len() - 1].to_string())
            } else if value.parse::<bool>().is_ok()
                || value.parse::<i64>().is_ok()
                || value.parse::<u64>().is_ok()
                || value.parse::<f64>().is_ok()
            {
                FieldValue::Exact(value.to_string())
            } else {
                // Anything else is a regular expression over the
                // debug representation, like EnvFilter.
                FieldValue::Regex(regex::Regex::new(value).ok()?)
            };
            Some(FieldMatch {
                name: name.to_string(),
                value: Some(parsed),
            })
        }
    }
}

fn parse_directive(text: &str) -> Option<Directive> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(open) = text.find('[') {
        let target_part = text[..open].trim();
        let rest = &text[open + 1..];
        let close = rest.rfind(']')?;
        let inside = &rest[..close];
        let after = rest[close + 1..].trim();
        let level = if after.is_empty() {
            TRACE
        } else {
            parse_level(after.strip_prefix('=')?.trim())?
        };
        let target = if target_part.is_empty() {
            None
        } else if valid_name(target_part, true) {
            Some(target_part.replace('-', "_"))
        } else {
            return None;
        };
        let (span, fields) = match inside.find('{') {
            Some(brace) => {
                let span_part = inside[..brace].trim();
                let fields_part = inside[brace + 1..].strip_suffix('}')?;
                let mut fields = Vec::new();
                if !fields_part.trim().is_empty() {
                    for field in split_directives(fields_part) {
                        fields.push(parse_field_match(&field)?);
                    }
                }
                (span_part, fields)
            }
            None => (inside.trim(), Vec::new()),
        };
        let span = if span.is_empty() {
            None
        } else if valid_name(span, true) {
            Some(span.to_string())
        } else {
            return None;
        };
        if span.is_none() && fields.is_empty() {
            return None;
        }
        return Some(Directive {
            target,
            span,
            fields,
            level,
        });
    }
    if let Some((target, level)) = text.split_once('=') {
        let target = target.trim();
        if !valid_name(target, true) {
            return None;
        }
        return Some(Directive {
            target: Some(target.replace('-', "_")),
            span: None,
            fields: Vec::new(),
            level: parse_level(level.trim())?,
        });
    }
    if let Some(level) = parse_level(text) {
        return Some(Directive {
            target: None,
            span: None,
            fields: Vec::new(),
            level,
        });
    }
    if valid_name(text, true) {
        return Some(Directive {
            target: Some(text.replace('-', "_")),
            span: None,
            fields: Vec::new(),
            level: TRACE,
        });
    }
    None
}

/// Strict parse: any invalid directive fails the whole filter.
fn parse_strict(spec: &str) -> Option<Vec<Directive>> {
    let mut directives = Vec::new();
    for part in split_directives(spec) {
        if part.trim().is_empty() {
            continue;
        }
        directives.push(parse_directive(&part)?);
    }
    Some(directives)
}

/// Lossy parse with the `error` default when nothing valid remains
/// (`EnvFilter::new` / `from_default_env`).
fn parse_lossy(spec: &str) -> Vec<Directive> {
    let directives: Vec<Directive> = split_directives(spec)
        .iter()
        .filter(|part| !part.trim().is_empty())
        .filter_map(|part| parse_directive(part))
        .collect();
    if directives.is_empty() {
        vec![Directive {
            target: None,
            span: None,
            fields: Vec::new(),
            level: ERROR,
        }]
    } else {
        directives
    }
}

#[derive(Debug, Clone)]
struct RecordedField {
    name: String,
    /// Display form used in the formatted line.
    display: String,
    /// Debug form used for field-value matching.
    debug: String,
}

#[derive(Default)]
struct FieldRecorder {
    fields: Vec<RecordedField>,
}

impl FieldRecorder {
    fn push(&mut self, field: &Field, display: String, debug: String) {
        self.fields.push(RecordedField {
            name: field.name().to_string(),
            display,
            debug,
        });
    }
}

impl Visit for FieldRecorder {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let debug = format!("{value:?}");
        self.push(field, debug.clone(), debug);
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.push(field, value.to_string(), value.to_string());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push(field, value.to_string(), value.to_string());
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push(field, value.to_string(), value.to_string());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push(field, value.to_string(), value.to_string());
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push(field, value.to_string(), value.to_string());
    }
    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.push(field, value.to_string(), format!("{value:?}"));
    }
}

fn fields_match(matches: &[FieldMatch], recorded: &[RecordedField]) -> bool {
    matches.iter().all(|field_match| {
        recorded
            .iter()
            .find(|field| field.name == field_match.name)
            .is_some_and(|field| match &field_match.value {
                None => true,
                Some(FieldValue::Exact(expected)) => &field.debug == expected,
                Some(FieldValue::Regex(regex)) => regex.is_match(&field.debug),
            })
    })
}

struct SpanData {
    name: &'static str,
    target: &'static str,
    fields: Vec<RecordedField>,
}

enum Writer {
    Stdout,
    /// `with_test_writer`: through `print!` so libtest captures it.
    Test,
    Multi(super::log::MultiWriter),
}

pub struct FmtSubscriber {
    directives: Vec<Directive>,
    with_target: bool,
    writer: Writer,
    spans: Mutex<HashMap<u64, SpanData>>,
    next_id: AtomicU64,
}

thread_local! {
    static SPAN_STACK: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl FmtSubscriber {
    fn new(directives: Vec<Directive>, with_target: bool, writer: Writer) -> Self {
        FmtSubscriber {
            directives,
            with_target,
            writer,
            spans: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    fn has_dynamic(&self) -> bool {
        self.directives.iter().any(Directive::is_dynamic)
    }

    /// The most specific static directive decides; field-name-only
    /// directives additionally require those fields to exist.
    fn static_enabled(&self, metadata: &Metadata<'_>) -> bool {
        let mut best: Option<&Directive> = None;
        for directive in &self.directives {
            if directive.is_dynamic() || !directive.target_matches(metadata.target()) {
                continue;
            }
            let fields_present = directive.fields.iter().all(|field| {
                metadata
                    .fields()
                    .iter()
                    .any(|meta_field| meta_field.name() == field.name)
            });
            if !fields_present {
                continue;
            }
            if best.is_none_or(|current| directive.specificity() >= current.specificity()) {
                best = Some(directive);
            }
        }
        best.is_some_and(|directive| directive.level >= level_value(metadata.level()))
    }

    /// A dynamic directive whose span/field conditions are met by
    /// the current span scope (or, for span metadata, by the span
    /// being created) at a sufficient level.
    fn dynamic_enabled(&self, metadata: &Metadata<'_>) -> bool {
        let level = level_value(metadata.level());
        // Span creation: enable spans a dynamic directive names so
        // events inside them can match.
        if metadata.is_span() {
            return self.directives.iter().any(|directive| {
                directive.is_dynamic()
                    && directive.target_matches(metadata.target())
                    && directive
                        .span
                        .as_ref()
                        .is_none_or(|span| span == metadata.name())
                    && directive.fields.iter().all(|field| {
                        metadata
                            .fields()
                            .iter()
                            .any(|meta_field| meta_field.name() == field.name)
                    })
            });
        }
        let stack: Vec<u64> = SPAN_STACK.with(|stack| stack.borrow().clone());
        if stack.is_empty() {
            return false;
        }
        let spans = self.spans.lock().unwrap_or_else(|e| e.into_inner());
        self.directives.iter().any(|directive| {
            directive.is_dynamic()
                && directive.level >= level
                && stack.iter().any(|id| {
                    spans.get(id).is_some_and(|span| {
                        directive.target_matches(span.target)
                            && directive.span.as_ref().is_none_or(|name| name == span.name)
                            && fields_match(&directive.fields, &span.fields)
                    })
                })
        })
    }

    /// Field-value directives on the event itself can only be
    /// decided once the event's fields are recorded.
    fn event_field_enabled(&self, metadata: &Metadata<'_>, recorded: &[RecordedField]) -> bool {
        let level = level_value(metadata.level());
        self.directives.iter().any(|directive| {
            directive.is_dynamic()
                && directive.span.is_none()
                && directive.level >= level
                && directive.target_matches(metadata.target())
                && fields_match(&directive.fields, recorded)
        })
    }

    fn write_line(&self, line: &str) {
        match &self.writer {
            Writer::Stdout => {
                let mut stdout = std::io::stdout().lock();
                let _ = stdout.write_all(line.as_bytes());
                let _ = stdout.flush();
            }
            Writer::Test => print!("{line}"),
            Writer::Multi(writer) => {
                let mut writer = writer.clone();
                let _ = writer.write_all(line.as_bytes());
                let _ = writer.flush();
            }
        }
    }
}

impl Subscriber for FmtSubscriber {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.has_dynamic() {
            Interest::sometimes()
        } else if self.static_enabled(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.static_enabled(metadata) || self.dynamic_enabled(metadata)
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        use tracing::level_filters::LevelFilter as Filter;
        match self.directives.iter().map(|d| d.level).max().unwrap_or(OFF) {
            0 => Some(Filter::OFF),
            1 => Some(Filter::ERROR),
            2 => Some(Filter::WARN),
            3 => Some(Filter::INFO),
            4 => Some(Filter::DEBUG),
            _ => Some(Filter::TRACE),
        }
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut recorder = FieldRecorder::default();
        span.record(&mut recorder);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.spans.lock().unwrap_or_else(|e| e.into_inner()).insert(
            id,
            SpanData {
                name: span.metadata().name(),
                target: span.metadata().target(),
                fields: recorder.fields,
            },
        );
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let mut recorder = FieldRecorder::default();
        values.record(&mut recorder);
        if let Some(data) = self
            .spans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&span.into_u64())
        {
            data.fields.extend(recorder.fields);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        let mut recorder = FieldRecorder::default();
        event.record(&mut recorder);
        if !self.static_enabled(metadata)
            && !self.dynamic_enabled(metadata)
            && !self.event_field_enabled(metadata, &recorder.fields)
        {
            return;
        }
        let mut line = format!(
            "{} {:>5} ",
            format_timestamp(std::time::SystemTime::now()),
            metadata.level()
        );
        if self.with_target {
            line.push_str(metadata.target());
            line.push_str(": ");
        }
        // Span context, outermost first: `span{key=value}: `.
        let stack: Vec<u64> = SPAN_STACK.with(|stack| stack.borrow().clone());
        if !stack.is_empty() {
            let spans = self.spans.lock().unwrap_or_else(|e| e.into_inner());
            let mut seen = Vec::new();
            for id in &stack {
                if seen.contains(id) {
                    continue;
                }
                seen.push(*id);
                if let Some(span) = spans.get(id) {
                    line.push_str(span.name);
                    if !span.fields.is_empty() {
                        line.push('{');
                        line.push_str(
                            &span
                                .fields
                                .iter()
                                .map(|field| format!("{}={}", field.name, field.display))
                                .collect::<Vec<_>>()
                                .join(" "),
                        );
                        line.push('}');
                    }
                    line.push_str(": ");
                }
            }
        }
        let mut first = true;
        for field in &recorder.fields {
            if !first {
                line.push(' ');
            }
            first = false;
            if field.name == "message" {
                line.push_str(&field.display);
            } else {
                line.push_str(&format!("{}={}", field.name, field.display));
            }
        }
        line.push('\n');
        self.write_line(&line);
    }

    fn enter(&self, span: &Id) {
        SPAN_STACK.with(|stack| stack.borrow_mut().push(span.into_u64()));
    }

    fn exit(&self, span: &Id) {
        SPAN_STACK.with(|stack| {
            let mut stack = stack.borrow_mut();
            if let Some(position) = stack.iter().rposition(|id| *id == span.into_u64()) {
                stack.remove(position);
            }
        });
    }

    fn try_close(&self, span: Id) -> bool {
        self.spans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&span.into_u64())
            .is_some()
    }
}

/// UTC RFC 3339 with microseconds, the default `fmt` timer format.
fn format_timestamp(time: std::time::SystemTime) -> String {
    let duration = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = duration.as_secs() as i64;
    let micros = duration.subsec_micros();
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60
    )
}

fn try_init(subscriber: FmtSubscriber) {
    let _ = tracing::subscriber::set_global_default(subscriber);
}

/// `EnvFilter::try_from_default_env().unwrap_or_else(|_|
/// EnvFilter::new(level_str))` + `fmt().with_target(false)`, with
/// the multi-writer when a log file is configured.
pub fn init_logger(level_str: &str, file: Option<super::log::MultiWriter>) {
    let directives = match std::env::var("RUST_LOG") {
        Ok(spec) => match parse_strict(&spec) {
            Some(directives) => directives,
            None => parse_lossy(level_str),
        },
        Err(_) => parse_lossy(level_str),
    };
    let writer = match file {
        Some(writer) => Writer::Multi(writer),
        None => Writer::Stdout,
    };
    try_init(FmtSubscriber::new(directives, false, writer));
}

/// `fmt().with_env_filter(EnvFilter::from_default_env())
/// .with_test_writer().try_init()` for tests.
pub fn init_test_writer_from_env() {
    let directives = match std::env::var("RUST_LOG") {
        Ok(spec) => parse_lossy(&spec),
        Err(_) => parse_lossy(""),
    };
    try_init(FmtSubscriber::new(directives, true, Writer::Test));
}

/// `fmt().with_env_filter(spec).with_test_writer().try_init()`
/// for tests.
pub fn init_test_writer_with_filter(spec: &str) {
    try_init(FmtSubscriber::new(parse_lossy(spec), true, Writer::Test));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled(spec: &str, target: &str, level: Level) -> bool {
        // Build metadata through a leaked callsite-free path: use
        // the directive logic directly.
        let directives = parse_lossy(spec);
        let mut best: Option<&Directive> = None;
        for directive in &directives {
            if directive.is_dynamic() || !directive.target_matches(target) {
                continue;
            }
            if best.is_none_or(|current| directive.specificity() >= current.specificity()) {
                best = Some(directive);
            }
        }
        best.is_some_and(|directive| directive.level >= level_value(&level))
    }

    #[test]
    fn directive_parsing_and_specificity() {
        assert!(enabled("info", "any::thing", Level::INFO));
        assert!(!enabled("info", "any::thing", Level::DEBUG));
        assert!(enabled("my_crate", "my_crate::mod", Level::TRACE));
        assert!(enabled("my-crate=debug", "my_crate::mod", Level::DEBUG));
        // Most specific directive decides.
        assert!(!enabled(
            "info,my_crate=error",
            "my_crate::mod",
            Level::INFO
        ));
        assert!(enabled("info,my_crate=error", "other", Level::INFO));
        assert!(!enabled("my_crate=off,info", "my_crate", Level::ERROR));
        // Lossy: invalid directives dropped, error default remains.
        assert!(enabled("bogus!!,also=bad", "x", Level::ERROR));
        assert!(!enabled("bogus!!", "x", Level::WARN));
        assert!(enabled("", "x", Level::ERROR));
        // Strict: empty is valid (no directives), invalid is not.
        assert_eq!(parse_strict("").unwrap().len(), 0);
        assert!(parse_strict("info,bogus!!").is_none());
        assert!(parse_strict("my_crate[span{field=1}]=debug").is_some());
        assert!(parse_strict("[{field=/a,b/}]").is_some());
    }

    #[test]
    fn timestamp_format() {
        let time = std::time::UNIX_EPOCH + std::time::Duration::new(1_767_225_600, 123_456_000);
        assert_eq!(format_timestamp(time), "2026-01-01T00:00:00.123456Z");
        assert_eq!(
            format_timestamp(std::time::UNIX_EPOCH),
            "1970-01-01T00:00:00.000000Z"
        );
    }
}
