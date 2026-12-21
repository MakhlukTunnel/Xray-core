#[cfg(test)]
mod tests {
    use super::super::config::GrpcConfig;

    #[test]
    fn test_grpc_config_creation() {
        let cfg = GrpcConfig::new("GunService");
        assert_eq!(cfg.service_name, "GunService");
        assert_eq!(cfg.idle_timeout, 10);
        assert_eq!(cfg.health_check_timeout, 20);
        assert_eq!(cfg.authority, "");
    }

    #[test]
    fn plain_service_name_paths() {
        let cfg = GrpcConfig::new("GunService");
        assert_eq!(cfg.get_service_name(), "GunService");
        assert_eq!(cfg.get_tun_stream_name(), "Tun");
        assert_eq!(cfg.get_tun_multi_stream_name(), "TunMulti");
        assert_eq!(cfg.stream_path(false), "/GunService/Tun");
        assert_eq!(cfg.stream_path(true), "/GunService/TunMulti");
        // Go url.PathEscape: space and '?' escaped, sub-delims kept.
        let cfg = GrpcConfig::new("a b?c$d&e+f:g=h@i;j,k");
        assert_eq!(cfg.get_service_name(), "a%20b%3Fc$d&e+f:g=h@i%3Bj%2Ck");
    }

    #[test]
    fn custom_service_name_paths() {
        // Server form: both stream names after the last '/'.
        let cfg = GrpcConfig::new("/a/b/tun|multi");
        assert_eq!(cfg.get_service_name(), "a/b");
        assert_eq!(cfg.get_tun_stream_name(), "tun");
        assert_eq!(cfg.get_tun_multi_stream_name(), "multi");
        assert_eq!(cfg.stream_path(false), "/a/b/tun");
        assert_eq!(cfg.stream_path(true), "/a/b/multi");
        // Client form: single ending is the stream name either way.
        let cfg = GrpcConfig::new("/a/b/multi");
        assert_eq!(cfg.get_service_name(), "a/b");
        assert_eq!(cfg.get_tun_stream_name(), "multi");
        assert_eq!(cfg.get_tun_multi_stream_name(), "multi");
        // Segments are escaped individually.
        let cfg = GrpcConfig::new("/a b/c d/e f|g h");
        assert_eq!(cfg.stream_path(false), "/a%20b/c%20d/e%20f");
        assert_eq!(cfg.stream_path(true), "/a%20b/c%20d/g%20h");
        // Degenerate custom paths follow the Go index arithmetic.
        let cfg = GrpcConfig::new("/");
        assert_eq!(cfg.get_service_name(), "");
        assert_eq!(cfg.get_tun_stream_name(), "");
        let cfg = GrpcConfig::new("/only");
        assert_eq!(cfg.get_service_name(), "");
        assert_eq!(cfg.stream_path(false), "//only");
    }
}
