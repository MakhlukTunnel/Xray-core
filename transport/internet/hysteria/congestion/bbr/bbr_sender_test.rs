//! Port of Go `congestion/bbr/bbr_sender_test.go`.

use super::super::common::pacer::INITIAL_PACKET_SIZE;
use super::bbr_sender::{
    BbrSender, DEFAULT_HIGH_GAIN, DERIVED_HIGH_CWND_GAIN, MIN_CONGESTION_WINDOW_PACKETS, Profile,
    parse_profile,
};

#[test]
fn test_set_max_datagram_size_rescales_packet_sized_windows() {
    const OLD: u64 = 1000;
    const NEW: u64 = 1400;
    const INITIAL_PACKETS: u64 = 20;
    const MAX_PACKETS: u64 = 80;
    let mut b = BbrSender::new_bbr_sender(
        OLD,
        INITIAL_PACKETS * OLD,
        MAX_PACKETS * OLD,
        Profile::Standard,
    );
    b.congestion_window = b.initial_congestion_window;
    b.set_max_datagram_size(NEW);
    assert_eq!(b.initial_congestion_window, INITIAL_PACKETS * NEW);
    assert_eq!(b.max_congestion_window, MAX_PACKETS * NEW);
    assert_eq!(b.min_congestion_window, MIN_CONGESTION_WINDOW_PACKETS * NEW);
    assert_eq!(b.congestion_window, INITIAL_PACKETS * NEW);
}

#[test]
fn test_set_max_datagram_size_clamps_congestion_window() {
    const OLD: u64 = 1000;
    const NEW: u64 = 1400;
    let mut b = BbrSender::new(OLD, Profile::Standard);
    b.congestion_window = b.min_congestion_window + OLD;
    b.recovery_window = b.min_congestion_window + OLD;
    b.set_max_datagram_size(NEW);
    assert_eq!(b.congestion_window, b.min_congestion_window);
    assert_eq!(b.recovery_window, b.min_congestion_window);
}

#[test]
fn test_new_bbr_sender_applies_profiles() {
    struct Case {
        profile: Profile,
        high_gain: f64,
        high_cwnd_gain: f64,
        congestion_window_gain_constant: f64,
        num_startup_rtts: i64,
        drain_to_target: bool,
        detect_overshooting: bool,
        bytes_lost_multiplier: u8,
        enable_ack_aggregation_during_startup: bool,
        expire_ack_aggregation_in_startup: bool,
        enable_overestimate_avoidance: bool,
        reduce_extra_acked_on_bandwidth_increase: bool,
    }
    let cases = [
        Case {
            profile: Profile::Standard,
            high_gain: DEFAULT_HIGH_GAIN,
            high_cwnd_gain: DERIVED_HIGH_CWND_GAIN,
            congestion_window_gain_constant: 2.0,
            num_startup_rtts: 3,
            drain_to_target: false,
            detect_overshooting: false,
            bytes_lost_multiplier: 2,
            enable_ack_aggregation_during_startup: false,
            expire_ack_aggregation_in_startup: false,
            enable_overestimate_avoidance: false,
            reduce_extra_acked_on_bandwidth_increase: false,
        },
        Case {
            profile: Profile::Conservative,
            high_gain: 2.25,
            high_cwnd_gain: 1.75,
            congestion_window_gain_constant: 1.75,
            num_startup_rtts: 2,
            drain_to_target: true,
            detect_overshooting: true,
            bytes_lost_multiplier: 1,
            enable_ack_aggregation_during_startup: false,
            expire_ack_aggregation_in_startup: false,
            enable_overestimate_avoidance: true,
            reduce_extra_acked_on_bandwidth_increase: true,
        },
        Case {
            profile: Profile::Aggressive,
            high_gain: 3.0,
            high_cwnd_gain: 2.25,
            congestion_window_gain_constant: 2.5,
            num_startup_rtts: 4,
            drain_to_target: false,
            detect_overshooting: false,
            bytes_lost_multiplier: 2,
            enable_ack_aggregation_during_startup: true,
            expire_ack_aggregation_in_startup: true,
            enable_overestimate_avoidance: false,
            reduce_extra_acked_on_bandwidth_increase: false,
        },
    ];
    for tc in cases {
        let b = BbrSender::new(INITIAL_PACKET_SIZE, tc.profile);
        assert_eq!(b.profile, tc.profile);
        assert_eq!(b.high_gain, tc.high_gain);
        assert_eq!(b.high_cwnd_gain, tc.high_cwnd_gain);
        assert_eq!(
            b.congestion_window_gain_constant,
            tc.congestion_window_gain_constant
        );
        assert_eq!(b.num_startup_rtts, tc.num_startup_rtts);
        assert_eq!(b.drain_to_target, tc.drain_to_target);
        assert_eq!(b.detect_overshooting, tc.detect_overshooting);
        assert_eq!(
            b.bytes_lost_multiplier_while_detecting_overshooting,
            tc.bytes_lost_multiplier
        );
        assert_eq!(
            b.enable_ack_aggregation_during_startup,
            tc.enable_ack_aggregation_during_startup
        );
        assert_eq!(
            b.expire_ack_aggregation_in_startup,
            tc.expire_ack_aggregation_in_startup
        );
        assert_eq!(
            b.sampler.is_overestimate_avoidance_enabled(),
            tc.enable_overestimate_avoidance
        );
        assert_eq!(
            b.sampler
                .max_ack_height_tracker
                .reduce_extra_acked_on_bandwidth_increase,
            tc.reduce_extra_acked_on_bandwidth_increase
        );
        assert_eq!(b.pacing_gain, b.high_gain);
        assert_eq!(b.congestion_window_gain, b.high_cwnd_gain);
    }
}

#[test]
fn test_parse_profile() {
    assert_eq!(parse_profile("").unwrap(), Profile::Standard);
    assert_eq!(parse_profile("Aggressive").unwrap(), Profile::Aggressive);
    assert_eq!(
        parse_profile("turbo").unwrap_err(),
        "unsupported BBR profile \"turbo\""
    );
}
