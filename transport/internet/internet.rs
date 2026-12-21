pub const DEFAULT_STREAM_BUFFER_SIZE: usize = 64 * 1024;

/// x/net/http2.Transport defaults shared by HTTP CONNECT and XHTTP.
pub(crate) fn go_http2_client() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(4 << 20)
        .initial_connection_window_size((1 << 30) + 65_535)
        .max_frame_size(1 << 20)
        .max_header_list_size(10 << 20)
        .stream_window_update_threshold(4096)
        .go_request_pseudo_order(true)
        .go_hpack_choices(true)
        .initial_max_send_streams(100);
    builder
}

pub fn is_valid_http_host(request: &str, config: &str) -> bool {
    let r = request.to_lowercase();
    let c = config.to_lowercase();
    if let Some((h, _)) = r.split_once(':') {
        h == c
    } else {
        r == c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_is_valid_http_host() {
        assert!(is_valid_http_host("example.com", "example.com"));
        assert!(is_valid_http_host("EXAMPLE.COM", "example.com"));
        assert!(is_valid_http_host("example.com:8080", "example.com"));
        assert!(!is_valid_http_host("other.com", "example.com"));
        assert!(!is_valid_http_host("other.com:443", "example.com"));
    }
}
