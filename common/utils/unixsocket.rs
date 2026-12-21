//! Port of `common/utils/unixsocket.go` (Xray-core): platform-specific
//! Unix socket path resolution and splitting an HTTP-over-Unix-socket
//! target into an HTTP URL plus a socket path.

/// Length of `syscall.RawSockaddrUnix{}.Path` on Linux/Android, the size
/// a `@@` abstract socket name is padded to for HAProxy compatibility.
const RAW_SOCKADDR_UNIX_PATH_LEN: usize = 108;

/// Applies platform-specific transformations to a Unix socket path,
/// matching the listen-side behaviour in
/// `transport/internet/system_listener.go`.
///
/// For abstract sockets (prefix `@`) on Linux/Android:
///   - single `@` — used as-is (lock-free abstract socket)
///   - double `@@` — stripped to single `@` and padded with NUL bytes to
///     `syscall.RawSockaddrUnix{}.Path` length (HAProxy compat); a name
///     longer than that is truncated, as Go's `copy` does.
///
/// Filesystem paths and abstract sockets on other platforms are returned
/// unchanged. The returned string may contain NUL bytes; callers dialing
/// or binding convert the leading `@` to a NUL byte.
pub fn resolve_socket_path(path: &str) -> String {
    if path.is_empty() || !path.starts_with('@') {
        return path.to_string();
    }
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return path.to_string();
    }
    if path.len() > 1 && path.as_bytes()[1] == b'@' {
        let mut full_addr = vec![0u8; RAW_SOCKADDR_UNIX_PATH_LEN];
        let name = &path.as_bytes()[1..];
        let copied = name.len().min(RAW_SOCKADDR_UNIX_PATH_LEN);
        full_addr[..copied].copy_from_slice(&name[..copied]);
        // The name comes from a `&str` and the padding is NUL, so the
        // buffer is always valid UTF-8 unless truncation split a
        // multi-byte character at the boundary; Go keeps the raw bytes,
        // Rust keeps the longest valid prefix in that case.
        return match String::from_utf8(full_addr) {
            Ok(resolved) => resolved,
            Err(error) => {
                let valid = error.utf8_error().valid_up_to();
                String::from_utf8_lossy(&error.into_bytes()[..valid]).into_owned()
            }
        };
    }
    path.to_string()
}

/// `filepath.IsAbs` for the target platform: a leading `/` on Unix, and
/// on Windows also a leading `\` or a drive-letter prefix (`C:\`, `C:/`).
fn filepath_is_abs(path: &str) -> bool {
    if path.starts_with('/') {
        return true;
    }
    #[cfg(windows)]
    {
        let bytes = path.as_bytes();
        if path.starts_with('\\') {
            return true;
        }
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return true;
        }
    }
    false
}

/// Splits a target into an HTTP URL and an optional Unix socket path.
/// For regular http(s) URLs the input is returned unchanged with an
/// empty socket path. For Unix sockets the format is:
///
/// ```text
/// /path/to/socket.sock[:/http/path]
/// @abstract[:/http/path]
/// @@padded[:/http/path]
/// ```
///
/// The `:/` separator delimits the socket path from the HTTP request
/// path. If omitted, `/` is used.
pub fn split_http_unix_url(raw: &str) -> (String, String) {
    if raw.is_empty() || (!filepath_is_abs(raw) && !raw.starts_with('@')) {
        return (raw.to_string(), String::new());
    }
    if let Some(idx) = raw.find(":/") {
        return (
            format!("http://localhost{}", &raw[idx + 1..]),
            raw[..idx].to_string(),
        );
    }
    ("http://localhost/".to_string(), raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_socket_path_cases() {
        // Filesystem paths and the empty path pass through unchanged.
        assert_eq!(resolve_socket_path(""), "");
        assert_eq!(resolve_socket_path("/run/xray.sock"), "/run/xray.sock");
        assert_eq!(resolve_socket_path("relative.sock"), "relative.sock");
        // A lone `@` is not a double-@ name.
        assert_eq!(resolve_socket_path("@"), "@");
        // Single-@ abstract names are used as-is.
        assert_eq!(resolve_socket_path("@abstract"), "@abstract");

        let padded = resolve_socket_path("@@padded");
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(padded.len(), RAW_SOCKADDR_UNIX_PATH_LEN);
            assert!(padded.starts_with("@padded"));
            assert!(padded["@padded".len()..].bytes().all(|b| b == 0));
            // Overlong names truncate to the sockaddr path length, as
            // Go's copy into the fixed buffer does.
            let long = format!("@@{}", "a".repeat(200));
            let resolved = resolve_socket_path(&long);
            assert_eq!(resolved.len(), RAW_SOCKADDR_UNIX_PATH_LEN);
            assert!(resolved.starts_with('@'));
            assert!(resolved[1..].bytes().all(|b| b == b'a'));
        } else {
            assert_eq!(padded, "@@padded");
        }
    }

    #[test]
    fn split_http_unix_url_cases() {
        let cases: &[(&str, &str, &str)] = &[
            ("", "", ""),
            ("http://example.com/api", "http://example.com/api", ""),
            ("https://example.com/api", "https://example.com/api", ""),
            ("relative.sock", "relative.sock", ""),
            ("relative.sock:/api", "relative.sock:/api", ""),
            ("/run/xray.sock", "http://localhost/", "/run/xray.sock"),
            (
                "/run/xray.sock:/api/v1",
                "http://localhost/api/v1",
                "/run/xray.sock",
            ),
            ("@abstract", "http://localhost/", "@abstract"),
            ("@abstract:/hook", "http://localhost/hook", "@abstract"),
            ("@@padded:/hook", "http://localhost/hook", "@@padded"),
            // The first `:/` wins, even inside what looks like a path.
            ("/a:/b:/c", "http://localhost/b:/c", "/a"),
            ("/", "http://localhost/", "/"),
            ("@", "http://localhost/", "@"),
        ];
        for (raw, want_url, want_socket) in cases {
            let (url, socket) = split_http_unix_url(raw);
            assert_eq!(
                (url.as_str(), socket.as_str()),
                (*want_url, *want_socket),
                "split_http_unix_url({raw:?})"
            );
        }
        // A backslash path is not absolute on Unix (filepath.IsAbs), so
        // it is not treated as a socket target there.
        #[cfg(not(windows))]
        assert_eq!(
            split_http_unix_url("\\run\\xray.sock:/api"),
            ("\\run\\xray.sock:/api".to_string(), String::new())
        );
    }

    /// Interop: run testing/interop/utils/unixsocket.go built from the
    /// read-only baseline and compare both functions over the same
    /// matrix. Set XRAY_UTILS191_GO to the driver binary.
    #[test]
    #[ignore = "needs Go interop driver via XRAY_UTILS191_GO"]
    fn unixsocket_interop_go() {
        // Keep in sync with testing/interop/utils/unixsocket.go.
        let inputs = [
            "",
            "http://example.com/api",
            "https://example.com/api",
            "relative.sock",
            "relative.sock:/api",
            "/run/xray.sock",
            "/run/xray.sock:/api/v1",
            "@abstract",
            "@abstract:/hook",
            "@@padded",
            "@@padded:/hook",
            "/a:/b:/c",
            "/",
            "@",
            "@@",
            "\\run\\xray.sock:/api",
        ];
        let driver = std::env::var("XRAY_UTILS191_GO").expect("XRAY_UTILS191_GO");
        let output = std::process::Command::new(driver)
            .output()
            .expect("run Go interop driver");
        assert!(output.status.success(), "driver failed: {output:?}");
        let stdout = String::from_utf8(output.stdout).expect("driver stdout utf8");
        let mut lines = stdout.lines();
        for input in inputs {
            // The driver prints resolved/split values with NUL bytes
            // escaped as \x00 so padded names survive the pipe.
            let escape = |value: &str| value.replace('\0', "\\x00");
            let (url, socket) = split_http_unix_url(input);
            let expected = format!(
                "{}\t{}\t{}",
                escape(&resolve_socket_path(input)),
                escape(&url),
                escape(&socket)
            );
            assert_eq!(lines.next(), Some(expected.as_str()), "input {input:?}");
        }
        // The driver also exercises WeakCacheMap and prints a summary.
        assert_eq!(lines.next(), Some("weakcache answer=42,key=2"));
        assert_eq!(lines.next(), None, "extra driver output");
    }
}
