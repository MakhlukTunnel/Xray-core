#[cfg(test)]
mod tests {
    use super::super::duration::{parse_duration, parse_duration_ns};
    use std::time::Duration;

    #[test]
    fn test_parse_duration() {
        assert_eq!(parse_duration("10s"), Some(Duration::from_secs(10)));
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
    }

    #[test]
    fn test_parse_duration_go_semantics() {
        // Go time.ParseDuration: composite, fractional, micro units,
        // bare zero, signs.
        assert_eq!(parse_duration_ns("1m30s"), Some(90_000_000_000));
        assert_eq!(parse_duration_ns("1.5s"), Some(1_500_000_000));
        assert_eq!(parse_duration_ns(".5s"), Some(500_000_000));
        assert_eq!(parse_duration_ns("100us"), Some(100_000));
        assert_eq!(parse_duration_ns("100µs"), Some(100_000));
        assert_eq!(parse_duration_ns("100μs"), Some(100_000));
        assert_eq!(parse_duration_ns("0"), Some(0));
        assert_eq!(parse_duration_ns("-2s"), Some(-2_000_000_000));
        assert_eq!(parse_duration_ns("+2h45m"), Some(9_900_000_000_000));
        // Invalid: missing unit, unknown unit, empty, overflow.
        assert_eq!(parse_duration_ns("10"), None);
        assert_eq!(parse_duration_ns("10x"), None);
        assert_eq!(parse_duration_ns(""), None);
        assert_eq!(parse_duration_ns("s"), None);
        assert_eq!(parse_duration_ns("10000000000h"), None);
        // parse_duration rejects negatives.
        assert_eq!(parse_duration("-1s"), None);
        assert_eq!(parse_duration("0"), Some(Duration::ZERO));
    }
}
