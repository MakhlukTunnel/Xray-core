//! Port of Go `congestion/bbr/bbr_sender.go` as a quinn
//! congestion controller.
//!
//! Quinn adaptations (see bandwidth_sampler module doc):
//! ack batches arrive via `on_ack`/`on_end_acks`, losses via
//! one `on_congestion_event` per batch without packet
//! numbers, and quinn derives pacing from the window
//! (`1.25 * window / RTT`) instead of taking Go's pacing
//! rate, so `pacing_rate` is tracked for parity/metrics but
//! the window is what quinn enforces. `SetMaxDatagramSize`
//! rescales on decrease instead of panicking like Go, since
//! quinn reports MTU black-hole decreases through the same
//! callback. Debug prints follow `HYSTERIA_BBR_DEBUG`.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};

use super::super::common::pacer::Pacer;
use super::bandwidth::Bandwidth;
use super::bandwidth_sampler::{BandwidthSampler, INF_RTT, RoundTripCount, SendTimeState};
use super::windowed_filter::WindowedFilter;

pub const MIN_BPS: u64 = 65536; // 64 KB/s
pub const INITIAL_CONGESTION_WINDOW_PACKETS: u64 = 32;
pub const MIN_CONGESTION_WINDOW_PACKETS: u64 = 4;
/// quic-go `congestion.MaxCongestionWindowPackets`.
pub const MAX_CONGESTION_WINDOW_PACKETS: u64 = 10000;
pub const DEFAULT_HIGH_GAIN: f64 = 2.885;
pub const DERIVED_HIGH_CWND_GAIN: f64 = 2.0;
const DEBUG_ENV: &str = "HYSTERIA_BBR_DEBUG";

pub const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const GAIN_CYCLE_LENGTH: usize = PACING_GAIN.len();
const BANDWIDTH_WINDOW_SIZE: RoundTripCount = (GAIN_CYCLE_LENGTH + 2) as RoundTripCount;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: i64 = 3;
const DEFAULT_STARTUP_FULL_LOSS_COUNT: u64 = 8;
const QUIC_BBR2_DEFAULT_LOSS_THRESHOLD: f64 = 0.02;
/// quic-go `congestion.MaxPacketBufferSize`.
const MAX_PACKET_BUFFER_SIZE: u64 = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryState {
    NotInRecovery,
    Conservation,
    Growth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Conservative,
    Standard,
    Aggressive,
}

impl Profile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Profile::Conservative => "conservative",
            Profile::Standard => "standard",
            Profile::Aggressive => "aggressive",
        }
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Go `ParseProfile`.
pub fn parse_profile(profile: &str) -> Result<Profile, String> {
    match profile.to_ascii_lowercase().as_str() {
        "" | "standard" => Ok(Profile::Standard),
        "conservative" => Ok(Profile::Conservative),
        "aggressive" => Ok(Profile::Aggressive),
        _ => Err(format!("unsupported BBR profile {profile:?}")),
    }
}

struct ProfileConfig {
    high_gain: f64,
    high_cwnd_gain: f64,
    congestion_window_gain_constant: f64,
    num_startup_rtts: i64,
    drain_to_target: bool,
    detect_overshooting: bool,
    bytes_lost_multiplier: u8,
    enable_ack_aggregation_startup: bool,
    expire_ack_aggregation_startup: bool,
    enable_overestimate_avoidance: bool,
    reduce_extra_acked_on_bandwidth_increase: bool,
}

fn config_for_profile(profile: Profile) -> ProfileConfig {
    match profile {
        Profile::Conservative => ProfileConfig {
            high_gain: 2.25,
            high_cwnd_gain: 1.75,
            congestion_window_gain_constant: 1.75,
            num_startup_rtts: 2,
            drain_to_target: true,
            detect_overshooting: true,
            bytes_lost_multiplier: 1,
            enable_ack_aggregation_startup: false,
            expire_ack_aggregation_startup: false,
            enable_overestimate_avoidance: true,
            reduce_extra_acked_on_bandwidth_increase: true,
        },
        Profile::Aggressive => ProfileConfig {
            high_gain: 3.0,
            high_cwnd_gain: 2.25,
            congestion_window_gain_constant: 2.5,
            num_startup_rtts: 4,
            drain_to_target: false,
            detect_overshooting: false,
            bytes_lost_multiplier: 2,
            enable_ack_aggregation_startup: true,
            expire_ack_aggregation_startup: true,
            enable_overestimate_avoidance: false,
            reduce_extra_acked_on_bandwidth_increase: false,
        },
        Profile::Standard => ProfileConfig {
            high_gain: DEFAULT_HIGH_GAIN,
            high_cwnd_gain: DERIVED_HIGH_CWND_GAIN,
            congestion_window_gain_constant: 2.0,
            num_startup_rtts: ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP,
            drain_to_target: false,
            detect_overshooting: false,
            bytes_lost_multiplier: 2,
            enable_ack_aggregation_startup: false,
            expire_ack_aggregation_startup: false,
            enable_overestimate_avoidance: false,
            reduce_extra_acked_on_bandwidth_increase: false,
        },
    }
}

#[derive(Debug, Clone)]
pub struct BbrSender {
    pub pacer: Pacer,
    pub mode: BbrMode,
    pub sampler: BandwidthSampler,
    round_trip_count: RoundTripCount,
    last_sent_packet: Option<u64>,
    current_round_trip_end: Option<u64>,
    num_loss_events_in_round: u64,
    bytes_lost_in_round: u64,
    pub max_bandwidth: WindowedFilter<Bandwidth, RoundTripCount>,
    pub min_rtt: Duration,
    min_rtt_timestamp: Option<Instant>,
    rtt_stats_min: Duration,
    pub congestion_window: u64,
    pub initial_congestion_window: u64,
    pub max_congestion_window: u64,
    pub min_congestion_window: u64,
    pub profile: Profile,
    pub high_gain: f64,
    pub high_cwnd_gain: f64,
    pub drain_gain: f64,
    pub pacing_rate_value: Bandwidth,
    pub pacing_gain: f64,
    pub congestion_window_gain: f64,
    pub congestion_window_gain_constant: f64,
    pub num_startup_rtts: i64,
    cycle_current_offset: usize,
    last_cycle_start: Option<Instant>,
    is_at_full_bandwidth: bool,
    rounds_without_bandwidth_gain: i64,
    bandwidth_at_last_round: Bandwidth,
    exiting_quiescence: bool,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_round_passed: bool,
    last_sample_is_app_limited: bool,
    has_no_app_limited_sample: bool,
    recovery_state: RecoveryState,
    end_recovery_at: Option<u64>,
    pub recovery_window: u64,
    pub enable_ack_aggregation_during_startup: bool,
    pub expire_ack_aggregation_in_startup: bool,
    pub drain_to_target: bool,
    pub detect_overshooting: bool,
    bytes_lost_while_detecting_overshooting: u64,
    pub bytes_lost_multiplier_while_detecting_overshooting: u8,
    cwnd_to_calculate_min_pacing_rate: u64,
    max_congestion_window_with_network_parameters_adjusted: u64,
    pub max_datagram_size: u64,
    bytes_in_flight: u64,
    // Quinn ack-batch accumulation between on_ack/on_end_acks.
    pending_acked_bytes: u64,
    debug: bool,
}

impl BbrSender {
    /// Go `NewBbrSender`.
    pub fn new(initial_max_datagram_size: u64, profile: Profile) -> Self {
        Self::new_bbr_sender(
            initial_max_datagram_size,
            INITIAL_CONGESTION_WINDOW_PACKETS * initial_max_datagram_size,
            MAX_CONGESTION_WINDOW_PACKETS * initial_max_datagram_size,
            profile,
        )
    }

    pub fn new_bbr_sender(
        initial_max_datagram_size: u64,
        initial_congestion_window: u64,
        initial_max_congestion_window: u64,
        profile: Profile,
    ) -> Self {
        let debug = std::env::var(DEBUG_ENV)
            .map(|v| matches!(v.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True"))
            .unwrap_or(false);
        let mut b = Self {
            pacer: Pacer::new(MIN_BPS),
            mode: BbrMode::Startup,
            sampler: BandwidthSampler::new(BANDWIDTH_WINDOW_SIZE),
            round_trip_count: 0,
            last_sent_packet: None,
            current_round_trip_end: None,
            num_loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            max_bandwidth: WindowedFilter::new_max(BANDWIDTH_WINDOW_SIZE),
            min_rtt: Duration::ZERO,
            min_rtt_timestamp: None,
            rtt_stats_min: Duration::ZERO,
            congestion_window: initial_congestion_window,
            initial_congestion_window,
            max_congestion_window: initial_max_congestion_window,
            min_congestion_window: min_congestion_window_for_max_datagram_size(
                initial_max_datagram_size,
            ),
            profile: Profile::Standard,
            high_gain: DEFAULT_HIGH_GAIN,
            high_cwnd_gain: DERIVED_HIGH_CWND_GAIN,
            drain_gain: 1.0 / DEFAULT_HIGH_GAIN,
            pacing_rate_value: Bandwidth::ZERO,
            pacing_gain: 1.0,
            congestion_window_gain: 1.0,
            congestion_window_gain_constant: 2.0,
            num_startup_rtts: ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP,
            cycle_current_offset: 0,
            last_cycle_start: None,
            is_at_full_bandwidth: false,
            rounds_without_bandwidth_gain: 0,
            bandwidth_at_last_round: Bandwidth::ZERO,
            exiting_quiescence: false,
            exit_probe_rtt_at: None,
            probe_rtt_round_passed: false,
            last_sample_is_app_limited: false,
            has_no_app_limited_sample: false,
            recovery_state: RecoveryState::NotInRecovery,
            end_recovery_at: None,
            recovery_window: initial_max_congestion_window,
            enable_ack_aggregation_during_startup: false,
            expire_ack_aggregation_in_startup: false,
            drain_to_target: false,
            detect_overshooting: false,
            bytes_lost_while_detecting_overshooting: 0,
            bytes_lost_multiplier_while_detecting_overshooting: 2,
            cwnd_to_calculate_min_pacing_rate: initial_congestion_window,
            max_congestion_window_with_network_parameters_adjusted: initial_max_congestion_window,
            max_datagram_size: initial_max_datagram_size,
            bytes_in_flight: 0,
            pending_acked_bytes: 0,
            debug,
        };
        b.pacer.set_max_datagram_size(initial_max_datagram_size);
        b.apply_profile(profile);
        if b.debug {
            b.debug_print(&format!("Profile: {}", b.profile));
        }
        b.enter_startup_mode();
        b
    }

    fn apply_profile(&mut self, profile: Profile) {
        let cfg = config_for_profile(profile);
        self.profile = profile;
        self.high_gain = cfg.high_gain;
        self.high_cwnd_gain = cfg.high_cwnd_gain;
        self.drain_gain = 1.0 / cfg.high_gain;
        self.congestion_window_gain_constant = cfg.congestion_window_gain_constant;
        self.num_startup_rtts = cfg.num_startup_rtts;
        self.drain_to_target = cfg.drain_to_target;
        self.detect_overshooting = cfg.detect_overshooting;
        self.bytes_lost_multiplier_while_detecting_overshooting = cfg.bytes_lost_multiplier;
        self.enable_ack_aggregation_during_startup = cfg.enable_ack_aggregation_startup;
        self.expire_ack_aggregation_in_startup = cfg.expire_ack_aggregation_startup;
        if cfg.enable_overestimate_avoidance {
            self.sampler.enable_overestimate_avoidance();
        }
        self.sampler.set_reduce_extra_acked_on_bandwidth_increase(
            cfg.reduce_extra_acked_on_bandwidth_increase,
        );
    }

    fn rescale_packet_sized_windows(&mut self, max_datagram_size: u64) {
        let old = self.max_datagram_size;
        self.max_datagram_size = max_datagram_size;
        self.initial_congestion_window =
            scale_byte_window(self.initial_congestion_window, old, max_datagram_size);
        self.max_congestion_window =
            scale_byte_window(self.max_congestion_window, old, max_datagram_size);
        self.min_congestion_window = min_congestion_window_for_max_datagram_size(max_datagram_size);
        self.cwnd_to_calculate_min_pacing_rate = scale_byte_window(
            self.cwnd_to_calculate_min_pacing_rate,
            old,
            max_datagram_size,
        );
        self.max_congestion_window_with_network_parameters_adjusted = scale_byte_window(
            self.max_congestion_window_with_network_parameters_adjusted,
            old,
            max_datagram_size,
        );
    }

    /// Go `SetMaxDatagramSize` (decrease rescales, see module doc).
    pub fn set_max_datagram_size(&mut self, size: u64) {
        if self.debug {
            self.debug_print(&format!("Max Datagram Size: {size}"));
        }
        let old_min = self.min_congestion_window;
        let old_initial = self.initial_congestion_window;
        self.rescale_packet_sized_windows(size);
        self.congestion_window = if self.congestion_window == old_min {
            self.min_congestion_window
        } else if self.congestion_window == old_initial {
            self.initial_congestion_window
        } else {
            self.congestion_window
                .clamp(self.min_congestion_window, self.max_congestion_window)
        };
        self.recovery_window = self
            .recovery_window
            .clamp(self.min_congestion_window, self.max_congestion_window);
        self.pacer.set_max_datagram_size(size);
    }

    pub fn in_slow_start(&self) -> bool {
        self.mode == BbrMode::Startup
    }

    pub fn in_recovery(&self) -> bool {
        self.recovery_state != RecoveryState::NotInRecovery
    }

    pub fn get_congestion_window(&self) -> u64 {
        if self.mode == BbrMode::ProbeRtt {
            return self.probe_rtt_congestion_window();
        }
        if self.in_recovery() {
            return self.congestion_window.min(self.recovery_window);
        }
        self.congestion_window
    }

    pub fn pacing_rate(&self) -> Bandwidth {
        if self.pacing_rate_value == Bandwidth::ZERO {
            return Bandwidth(
                (self.high_gain
                    * Bandwidth::from_delta(self.initial_congestion_window, self.get_min_rtt()).0
                        as f64) as u64,
            );
        }
        self.pacing_rate_value
    }

    pub fn bandwidth_estimate(&self) -> Bandwidth {
        self.max_bandwidth.get_best()
    }

    fn bandwidth_for_pacer(&self) -> u64 {
        let bps = self.pacing_rate().bytes_per_sec();
        bps.max(MIN_BPS)
    }

    fn get_min_rtt(&self) -> Duration {
        if !self.min_rtt.is_zero() {
            return self.min_rtt;
        }
        if self.rtt_stats_min.is_zero() {
            Duration::from_millis(100)
        } else {
            self.rtt_stats_min
        }
    }

    fn get_target_congestion_window(&self, gain: f64) -> u64 {
        let bdp = bdp_from_rtt_and_bandwidth(self.get_min_rtt(), self.bandwidth_estimate());
        let mut window = (gain * bdp as f64) as u64;
        if window == 0 {
            window = (gain * self.initial_congestion_window as f64) as u64;
        }
        window.max(self.min_congestion_window)
    }

    fn probe_rtt_congestion_window(&self) -> u64 {
        self.min_congestion_window
    }

    fn maybe_update_min_rtt(&mut self, now: Instant, sample_min_rtt: Duration) -> bool {
        let expired = !self.min_rtt.is_zero()
            && self
                .min_rtt_timestamp
                .is_some_and(|t| now > t + MIN_RTT_EXPIRY);
        if expired || sample_min_rtt < self.min_rtt || self.min_rtt.is_zero() {
            self.min_rtt = sample_min_rtt;
            self.min_rtt_timestamp = Some(now);
        }
        expired
    }

    fn enter_startup_mode(&mut self) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = self.high_gain;
        self.congestion_window_gain = self.high_cwnd_gain;
        if self.debug {
            self.debug_print("Phase: STARTUP");
        }
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = BbrMode::ProbeBw;
        self.congestion_window_gain = self.congestion_window_gain_constant;
        // Go picks a random offset in {0, 2..7}; derive one
        // from the clock to avoid an RNG dependency here.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as usize)
            .unwrap_or(0);
        let mut offset = nanos % (GAIN_CYCLE_LENGTH - 1);
        if offset >= 1 {
            offset += 1;
        }
        self.cycle_current_offset = offset;
        self.last_cycle_start = Some(now);
        self.pacing_gain = PACING_GAIN[self.cycle_current_offset];
        if self.debug {
            self.debug_print("Phase: PROBE_BW");
        }
    }

    fn update_round_trip_counter(&mut self, last_acked_packet: u64) -> bool {
        if self.current_round_trip_end.is_none()
            || Some(last_acked_packet) > self.current_round_trip_end
        {
            self.round_trip_count += 1;
            self.current_round_trip_end = self.last_sent_packet;
            return true;
        }
        false
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, prior_in_flight: u64, has_losses: bool) {
        let mut should_advance = self
            .last_cycle_start
            .is_some_and(|t| now > t + self.get_min_rtt());
        if self.pacing_gain > 1.0
            && !has_losses
            && prior_in_flight < self.get_target_congestion_window(self.pacing_gain)
        {
            should_advance = false;
        }
        if self.pacing_gain < 1.0 && self.bytes_in_flight <= self.get_target_congestion_window(1.0)
        {
            should_advance = true;
        }
        if should_advance {
            self.cycle_current_offset = (self.cycle_current_offset + 1) % GAIN_CYCLE_LENGTH;
            self.last_cycle_start = Some(now);
            if self.drain_to_target
                && self.pacing_gain < 1.0
                && PACING_GAIN[self.cycle_current_offset] == 1.0
                && self.bytes_in_flight > self.get_target_congestion_window(1.0)
            {
                return;
            }
            self.pacing_gain = PACING_GAIN[self.cycle_current_offset];
        }
    }

    fn check_if_full_bandwidth_reached(&mut self, last_packet_send_state: &SendTimeState) {
        if self.last_sample_is_app_limited {
            return;
        }
        let target =
            Bandwidth((self.bandwidth_at_last_round.0 as f64 * STARTUP_GROWTH_TARGET) as u64);
        if self.bandwidth_estimate() >= target {
            self.bandwidth_at_last_round = self.bandwidth_estimate();
            self.rounds_without_bandwidth_gain = 0;
            if self.expire_ack_aggregation_in_startup {
                self.sampler
                    .reset_max_ack_height_tracker(0, self.round_trip_count);
            }
            return;
        }
        self.rounds_without_bandwidth_gain += 1;
        if self.rounds_without_bandwidth_gain >= self.num_startup_rtts
            || self.should_exit_startup_due_to_loss(last_packet_send_state)
        {
            self.is_at_full_bandwidth = true;
        }
    }

    fn maybe_app_limited(&mut self, bytes_in_flight: u64) {
        if bytes_in_flight < self.get_target_congestion_window(1.0) {
            self.sampler.on_app_limited();
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant) {
        if self.mode == BbrMode::Startup && self.is_at_full_bandwidth {
            self.mode = BbrMode::Drain;
            self.pacing_gain = self.drain_gain;
            self.congestion_window_gain = self.high_cwnd_gain;
            if self.debug {
                self.debug_print("Phase: DRAIN");
            }
        }
        if self.mode == BbrMode::Drain
            && self.bytes_in_flight <= self.get_target_congestion_window(1.0)
        {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        min_rtt_expired: bool,
    ) {
        if min_rtt_expired && !self.exiting_quiescence && self.mode != BbrMode::ProbeRtt {
            self.mode = BbrMode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = None;
            if self.debug {
                self.debug_print("Phase: PROBE_RTT");
            }
        }
        if self.mode == BbrMode::ProbeRtt {
            self.sampler.on_app_limited();
            if self.exit_probe_rtt_at.is_none() {
                if self.bytes_in_flight
                    < self.probe_rtt_congestion_window() + MAX_PACKET_BUFFER_SIZE
                {
                    self.exit_probe_rtt_at = Some(now + PROBE_RTT_TIME);
                    self.probe_rtt_round_passed = false;
                }
            } else {
                if is_round_start {
                    self.probe_rtt_round_passed = true;
                }
                if now >= self.exit_probe_rtt_at.unwrap() && self.probe_rtt_round_passed {
                    self.min_rtt_timestamp = Some(now);
                    if !self.is_at_full_bandwidth {
                        self.enter_startup_mode();
                    } else {
                        self.enter_probe_bandwidth_mode(now);
                    }
                }
            }
        }
        self.exiting_quiescence = false;
    }

    fn update_recovery_state(
        &mut self,
        last_acked_packet: u64,
        has_losses: bool,
        is_round_start: bool,
    ) {
        if !self.is_at_full_bandwidth {
            return;
        }
        if has_losses {
            self.end_recovery_at = self.last_sent_packet;
        }
        match self.recovery_state {
            RecoveryState::NotInRecovery => {
                if has_losses {
                    self.recovery_state = RecoveryState::Conservation;
                    self.recovery_window = 0;
                    self.current_round_trip_end = self.last_sent_packet;
                }
            }
            RecoveryState::Conservation => {
                if is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                if !has_losses && Some(last_acked_packet) > self.end_recovery_at {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            RecoveryState::Growth => {
                if !has_losses && Some(last_acked_packet) > self.end_recovery_at {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
        }
    }

    fn calculate_pacing_rate(&mut self, bytes_lost: u64) {
        if self.bandwidth_estimate() == Bandwidth::ZERO {
            return;
        }
        let target_rate = Bandwidth((self.pacing_gain * self.bandwidth_estimate().0 as f64) as u64);
        if self.is_at_full_bandwidth {
            self.pacing_rate_value = target_rate;
            return;
        }
        if self.pacing_rate_value == Bandwidth::ZERO && !self.rtt_stats_min.is_zero() {
            self.pacing_rate_value =
                Bandwidth::from_delta(self.initial_congestion_window, self.rtt_stats_min);
            return;
        }
        if self.detect_overshooting {
            self.bytes_lost_while_detecting_overshooting += bytes_lost;
            if self.pacing_rate_value > target_rate
                && self.bytes_lost_while_detecting_overshooting > 0
                && (self.has_no_app_limited_sample
                    || self.bytes_lost_while_detecting_overshooting
                        * self.bytes_lost_multiplier_while_detecting_overshooting as u64
                        > self.initial_congestion_window)
            {
                self.pacing_rate_value = target_rate.max(Bandwidth::from_delta(
                    self.cwnd_to_calculate_min_pacing_rate,
                    self.rtt_stats_min,
                ));
                self.bytes_lost_while_detecting_overshooting = 0;
                self.detect_overshooting = false;
            }
        }
        self.pacing_rate_value = self.pacing_rate_value.max(target_rate);
    }

    fn calculate_congestion_window(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == BbrMode::ProbeRtt {
            return;
        }
        let mut target_window = self.get_target_congestion_window(self.congestion_window_gain);
        if self.is_at_full_bandwidth {
            target_window += self.sampler.max_ack_height();
        } else if self.enable_ack_aggregation_during_startup {
            target_window += excess_acked;
        }
        if self.is_at_full_bandwidth {
            self.congestion_window = target_window.min(self.congestion_window + bytes_acked);
        } else if self.congestion_window < target_window
            || self.sampler.total_bytes_acked() < self.initial_congestion_window
        {
            self.congestion_window += bytes_acked;
        }
        self.congestion_window = self
            .congestion_window
            .clamp(self.min_congestion_window, self.max_congestion_window);
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64) {
        if self.recovery_state == RecoveryState::NotInRecovery {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window =
                (self.bytes_in_flight + bytes_acked).max(self.min_congestion_window);
            return;
        }
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            self.recovery_window = self.max_datagram_size;
        }
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }
        self.recovery_window = self
            .recovery_window
            .max(self.bytes_in_flight + bytes_acked)
            .max(self.min_congestion_window);
    }

    fn should_exit_startup_due_to_loss(&self, last_packet_send_state: &SendTimeState) -> bool {
        if self.num_loss_events_in_round < DEFAULT_STARTUP_FULL_LOSS_COUNT
            || !last_packet_send_state.is_valid
        {
            return false;
        }
        let inflight_at_send = last_packet_send_state.bytes_in_flight;
        inflight_at_send > 0
            && self.bytes_lost_in_round > 0
            && self.bytes_lost_in_round
                > (inflight_at_send as f64 * QUIC_BBR2_DEFAULT_LOSS_THRESHOLD) as u64
    }

    fn debug_print(&self, message: &str) {
        eprintln!("[BBRSender] {message}");
    }

    /// Go `OnCongestionEventEx`, split by quinn callbacks:
    /// ack batches and loss batches arrive separately.
    fn on_ack_batch(
        &mut self,
        event_time: Instant,
        largest_acked_packet: Option<u64>,
        acked_bytes: u64,
        prior_in_flight: u64,
        in_flight: u64,
    ) {
        let total_acked_before = self.sampler.total_bytes_acked();
        self.maybe_app_limited(prior_in_flight);
        self.bytes_in_flight = in_flight;

        let mut is_round_start = false;
        if let Some(largest) = largest_acked_packet {
            is_round_start = self.update_round_trip_counter(largest);
            self.update_recovery_state(largest, false, is_round_start);
        }
        let sample = self.sampler.on_congestion_event(
            event_time,
            largest_acked_packet,
            acked_bytes,
            self.max_bandwidth.get_best(),
            Bandwidth::INF,
            self.round_trip_count,
        );
        if sample.last_packet_send_state.is_valid {
            self.last_sample_is_app_limited = sample.last_packet_send_state.is_app_limited;
            self.has_no_app_limited_sample =
                self.has_no_app_limited_sample || !self.last_sample_is_app_limited;
        }
        if total_acked_before != self.sampler.total_bytes_acked()
            && (!sample.sample_is_app_limited
                || sample.sample_max_bandwidth > self.max_bandwidth.get_best())
        {
            self.max_bandwidth
                .update(sample.sample_max_bandwidth, self.round_trip_count);
        }
        let mut min_rtt_expired = false;
        if sample.sample_rtt != INF_RTT {
            min_rtt_expired = self.maybe_update_min_rtt(event_time, sample.sample_rtt);
        }
        if self.mode == BbrMode::ProbeBw {
            self.update_gain_cycle_phase(event_time, prior_in_flight, false);
        }
        if is_round_start && !self.is_at_full_bandwidth {
            let state = sample.last_packet_send_state;
            self.check_if_full_bandwidth_reached(&state);
        }
        self.maybe_exit_startup_or_drain(event_time);
        self.maybe_enter_or_exit_probe_rtt(event_time, is_round_start, min_rtt_expired);
        let bytes_acked = self.sampler.total_bytes_acked() - total_acked_before;
        self.calculate_pacing_rate(0);
        self.calculate_congestion_window(bytes_acked, sample.extra_acked);
        self.calculate_recovery_window(bytes_acked, 0);
        if let Some(largest) = largest_acked_packet {
            self.sampler
                .remove_obsolete_packets(largest.saturating_sub(2));
        }
        if is_round_start {
            self.num_loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
        }
    }

    fn on_loss_batch(&mut self, event_time: Instant, lost_bytes: u64) {
        let prior_in_flight = self.bytes_in_flight;
        self.maybe_app_limited(prior_in_flight);
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);
        self.sampler.on_packet_lost(lost_bytes);
        self.num_loss_events_in_round += 1;
        self.bytes_lost_in_round += lost_bytes;
        // Recovery entry in Go happens on the ack event that
        // carries the losses; here the loss batch is its own
        // event, so enter conservation directly.
        if self.is_at_full_bandwidth {
            self.end_recovery_at = self.last_sent_packet;
            if self.recovery_state == RecoveryState::NotInRecovery {
                self.recovery_state = RecoveryState::Conservation;
                self.recovery_window = 0;
                self.current_round_trip_end = self.last_sent_packet;
            }
        }
        if self.mode == BbrMode::ProbeBw {
            self.update_gain_cycle_phase(event_time, prior_in_flight, true);
        }
        self.maybe_exit_startup_or_drain(event_time);
        self.maybe_enter_or_exit_probe_rtt(event_time, false, false);
        self.calculate_pacing_rate(lost_bytes);
        self.calculate_congestion_window(0, 0);
        self.calculate_recovery_window(0, lost_bytes);
    }
}

fn min_congestion_window_for_max_datagram_size(max_datagram_size: u64) -> u64 {
    MIN_CONGESTION_WINDOW_PACKETS * max_datagram_size
}

fn scale_byte_window(window: u64, old_size: u64, new_size: u64) -> u64 {
    if old_size == new_size || old_size == 0 {
        return window;
    }
    (window as u128 * new_size as u128 / old_size as u128) as u64
}

fn bdp_from_rtt_and_bandwidth(rtt: Duration, bandwidth: Bandwidth) -> u64 {
    (rtt.as_nanos() * bandwidth.0 as u128 / 8 / 1_000_000_000) as u64
}

/// Go `GetInitialPacketSize`.
pub fn get_initial_packet_size(is_udp: bool) -> u64 {
    if is_udp {
        super::super::common::pacer::INITIAL_PACKET_SIZE
    } else {
        super::super::common::pacer::MIN_INITIAL_PACKET_SIZE
    }
}

impl Controller for BbrSender {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.pacer.set_bandwidth(self.bandwidth_for_pacer());
        self.pacer.sent_packet(now, bytes);
        self.last_sent_packet = Some(last_packet_number);
        let prior_in_flight = self.bytes_in_flight;
        if prior_in_flight == 0 {
            self.exiting_quiescence = true;
        }
        self.bytes_in_flight += bytes;
        self.sampler
            .on_packet_sent(now, last_packet_number, bytes, prior_in_flight, true);
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt_stats_min = rtt.min();
        self.pending_acked_bytes += bytes;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let acked = std::mem::take(&mut self.pending_acked_bytes);
        let prior_in_flight = in_flight + acked;
        self.on_ack_batch(
            now,
            largest_packet_num_acked,
            acked,
            prior_in_flight,
            in_flight,
        );
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 {
            return; // ECN mark; Go BBR has no ECN input
        }
        self.on_loss_batch(now, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.set_max_datagram_size(new_mtu as u64);
    }

    fn window(&self) -> u64 {
        self.get_congestion_window()
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.pacing_rate().0);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_congestion_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug, Clone)]
pub struct BbrConfig {
    pub profile: Profile,
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BbrSender::new(current_mtu as u64, self.profile))
    }
}
