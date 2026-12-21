use std::time::Duration;

/// Parse a Go `time.ParseDuration` string into signed nanoseconds.
///
/// Mirrors Go: an optional sign, then one or more `<number><unit>` groups
/// where the number may be fractional and the unit is one of
/// `ns`, `us`/`µs`/`μs`, `ms`, `s`, `m`, `h`. The bare string `"0"` is
/// valid without a unit. Overflow beyond i64 nanoseconds is an error.
pub fn parse_duration_ns(s: &str) -> Option<i64> {
    let orig = s;
    let mut rest = s;
    let mut neg = false;
    if let Some(stripped) = rest.strip_prefix('-') {
        neg = true;
        rest = stripped;
    } else if let Some(stripped) = rest.strip_prefix('+') {
        rest = stripped;
    }
    if rest.is_empty() {
        return None;
    }
    if rest == "0" {
        return Some(0);
    }
    let mut total: i128 = 0;
    while !rest.is_empty() {
        // Number part: digits with an optional fraction.
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (num, after_num) = rest.split_at(num_end);
        if num.is_empty() || num == "." {
            return None;
        }
        // Unit part: up to the next digit or dot.
        let unit_end = after_num
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(after_num.len());
        let (unit, after_unit) = after_num.split_at(unit_end);
        let unit_ns: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => return None,
        };
        let value: f64 = num.parse().ok()?;
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        total += (value * unit_ns as f64) as i128;
        if total > i64::MAX as i128 {
            return None;
        }
        rest = after_unit;
    }
    let _ = orig;
    let total = total as i64;
    Some(if neg { -total } else { total })
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    let ns = parse_duration_ns(s)?;
    if ns < 0 {
        return None;
    }
    Some(Duration::from_nanos(ns as u64))
}
