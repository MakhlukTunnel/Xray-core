#[cfg(test)]
mod tests {
    use crate::common::log::logger::{Logger, create_file_log_writer, new_logger};
    use crate::common::log::{GeneralMessage, Handler, LogLevel, Severity};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn test_logger_level_filtering() {
        let logger = Logger::new(LogLevel::Warning);
        assert!(logger.is_enabled(LogLevel::Error));
        assert!(logger.is_enabled(LogLevel::Warning));
        assert!(!logger.is_enabled(LogLevel::Info));
        assert!(!logger.is_enabled(LogLevel::Debug));
    }

    #[test]
    fn test_file_logger() {
        let temp_dir = std::env::temp_dir();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = temp_dir.join(format!("xray_test_log_{}.log", nanos));
        let path_str = path.to_str().unwrap();

        let creator = create_file_log_writer(path_str).expect("create file log writer");
        let handler = new_logger(creator);

        handler.handle(&GeneralMessage {
            severity: Severity::Info,
            content: "Test Log".to_string(),
        });

        thread::sleep(Duration::from_millis(200));
        handler.close();

        let content = std::fs::read_to_string(&path).expect("read log file");
        let _ = std::fs::remove_file(&path);

        assert!(
            content.contains("Test Log"),
            "Expect log text contains 'Test Log', but actually: {}",
            content
        );
        // Go log.Ldate|Ltime|Lmicroseconds prefix + [Severity] content.
        let line = content.trim_end();
        let bytes = line.as_bytes();
        assert_eq!(bytes.len() > 27, true, "line: {line}");
        assert_eq!(&line[4..5], "/");
        assert_eq!(&line[7..8], "/");
        assert_eq!(&line[10..11], " ");
        assert_eq!(&line[13..14], ":");
        assert_eq!(&line[16..17], ":");
        assert_eq!(&line[19..20], ".");
        assert_eq!(&line[26..], " [Info] Test Log");
    }

    #[test]
    fn test_go_duration_format() {
        use crate::common::log::dns::go_duration;
        assert_eq!(go_duration(Duration::ZERO), "0s");
        assert_eq!(go_duration(Duration::from_nanos(500)), "500ns");
        assert_eq!(go_duration(Duration::from_micros(500)), "500µs");
        assert_eq!(go_duration(Duration::from_micros(1500)), "1.5ms");
        assert_eq!(go_duration(Duration::from_millis(23)), "23ms");
        assert_eq!(go_duration(Duration::from_millis(1200)), "1.2s");
        assert_eq!(go_duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(go_duration(Duration::from_secs(3661)), "1h1m1s");
    }

    #[test]
    fn test_mask_addresses_go_format() {
        use crate::app::log::mask_addresses;
        assert_eq!(
            mask_addresses("from tcp:127.0.0.1:1234 accepted tcp:8.8.8.8:53", 16, 32),
            "from tcp:127.0.*.*:1234 accepted tcp:8.8.*.*:53"
        );
        assert_eq!(
            mask_addresses("from 127.0.0.1 accepted", 0, 0),
            "from [Masked IPv4] accepted"
        );
        assert_eq!(
            mask_addresses("from [2001:db8:1:2::1]:443 accepted", 32, 32),
            "from [2001:db8::/32]:443 accepted"
        );
        assert_eq!(
            mask_addresses("from [2001:db8::1]:443 accepted", 32, 0),
            "from [Masked IPv6]:443 accepted"
        );
        assert_eq!(
            mask_addresses("tcp:localhost:443", 16, 32),
            "tcp:localhost:443"
        );
    }
}
