//! Port of Go `congestion/bbr/bandwidth_sampler.go`.
//!
//! Quinn adaptation: quinn's `Controller` reports acked bytes
//! per packet without packet numbers and then one
//! `on_end_acks` with the largest acked packet number, where
//! quic-go hands the whole acked/lost packet lists to
//! `OnCongestionEventEx`. The sampler therefore takes one ack
//! batch (largest packet number + total acked bytes) and
//! produces the same delivery-rate sample Go computes for the
//! largest acked packet, with the batch total as its size.
//! Lost packets arrive without packet numbers, so
//! `on_packet_lost` only accounts bytes (no send state).

use std::cmp::Ordering;
use std::time::{Duration, Instant};

use super::bandwidth::{Bandwidth, bytes_from_bandwidth_and_time_delta};
use super::packet_number_indexed_queue::PacketNumberIndexedQueue;
use super::ringbuffer::RingBuffer;
use super::windowed_filter::WindowedFilter;

pub const INF_RTT: Duration = Duration::from_nanos(u64::MAX);
const DEFAULT_CONNECTION_STATE_MAP_QUEUE_SIZE: usize = 256;
const DEFAULT_CANDIDATES_BUFFER_SIZE: usize = 256;

pub type RoundTripCount = u64;

#[derive(Debug, Clone, Copy, Default)]
pub struct SendTimeState {
    pub is_valid: bool,
    pub is_app_limited: bool,
    pub total_bytes_sent: u64,
    pub total_bytes_acked: u64,
    pub total_bytes_lost: u64,
    pub bytes_in_flight: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ExtraAckedEvent {
    pub extra_acked: u64,
    pub bytes_acked: u64,
    pub time_delta: Duration,
    pub round: RoundTripCount,
}

impl PartialEq for ExtraAckedEvent {
    fn eq(&self, other: &Self) -> bool {
        self.extra_acked == other.extra_acked
    }
}
impl PartialOrd for ExtraAckedEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.extra_acked.cmp(&other.extra_acked))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BandwidthSample {
    pub bandwidth: Bandwidth,
    pub rtt: Duration,
    pub send_rate: Bandwidth,
    pub state_at_send: SendTimeState,
}

impl Default for BandwidthSample {
    fn default() -> Self {
        Self {
            bandwidth: Bandwidth::ZERO,
            rtt: Duration::ZERO,
            send_rate: Bandwidth::INF,
            state_at_send: SendTimeState::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MaxAckHeightTracker {
    max_ack_height_filter: WindowedFilter<ExtraAckedEvent, RoundTripCount>,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
    last_sent_packet_number_before_epoch: Option<u64>,
    num_ack_aggregation_epochs: u64,
    ack_aggregation_bandwidth_threshold: f64,
    start_new_aggregation_epoch_after_full_round: bool,
    pub reduce_extra_acked_on_bandwidth_increase: bool,
}

impl MaxAckHeightTracker {
    fn new(window_length: RoundTripCount) -> Self {
        Self {
            max_ack_height_filter: WindowedFilter::new_max(window_length),
            aggregation_epoch_start_time: None,
            aggregation_epoch_bytes: 0,
            last_sent_packet_number_before_epoch: None,
            num_ack_aggregation_epochs: 0,
            ack_aggregation_bandwidth_threshold: 1.0,
            start_new_aggregation_epoch_after_full_round: false,
            reduce_extra_acked_on_bandwidth_increase: false,
        }
    }

    pub fn get(&self) -> u64 {
        self.max_ack_height_filter.get_best().extra_acked
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &mut self,
        bandwidth_estimate: Bandwidth,
        is_new_max_bandwidth: bool,
        round_trip_count: RoundTripCount,
        last_sent_packet_number: Option<u64>,
        last_acked_packet_number: Option<u64>,
        ack_time: Instant,
        bytes_acked: u64,
    ) -> u64 {
        let mut force_new_epoch = false;
        if self.reduce_extra_acked_on_bandwidth_increase && is_new_max_bandwidth {
            let best = self.max_ack_height_filter.get_best();
            let second = self.max_ack_height_filter.get_second_best();
            let third = self.max_ack_height_filter.get_third_best();
            self.max_ack_height_filter.clear();
            for mut event in [best, second, third] {
                let expected =
                    bytes_from_bandwidth_and_time_delta(bandwidth_estimate, event.time_delta);
                if expected < event.bytes_acked {
                    event.extra_acked = event.bytes_acked - expected;
                    self.max_ack_height_filter.update(event, event.round);
                }
            }
        }
        if self.start_new_aggregation_epoch_after_full_round
            && self.last_sent_packet_number_before_epoch.is_some()
            && last_acked_packet_number > self.last_sent_packet_number_before_epoch
        {
            force_new_epoch = true;
        }
        if self.aggregation_epoch_start_time.is_none() || force_new_epoch {
            self.aggregation_epoch_bytes = bytes_acked;
            self.aggregation_epoch_start_time = Some(ack_time);
            self.last_sent_packet_number_before_epoch = last_sent_packet_number;
            self.num_ack_aggregation_epochs += 1;
            return 0;
        }
        let aggregation_delta =
            ack_time.saturating_duration_since(self.aggregation_epoch_start_time.unwrap());
        let expected = bytes_from_bandwidth_and_time_delta(bandwidth_estimate, aggregation_delta);
        if self.aggregation_epoch_bytes as f64
            <= self.ack_aggregation_bandwidth_threshold * expected as f64
        {
            self.aggregation_epoch_bytes = bytes_acked;
            self.aggregation_epoch_start_time = Some(ack_time);
            self.last_sent_packet_number_before_epoch = last_sent_packet_number;
            self.num_ack_aggregation_epochs += 1;
            return 0;
        }
        self.aggregation_epoch_bytes += bytes_acked;
        let extra = self.aggregation_epoch_bytes - expected;
        self.max_ack_height_filter.update(
            ExtraAckedEvent {
                extra_acked: extra,
                bytes_acked: self.aggregation_epoch_bytes,
                time_delta: aggregation_delta,
                round: round_trip_count,
            },
            round_trip_count,
        );
        extra
    }

    fn set_filter_window_length(&mut self, length: RoundTripCount) {
        self.max_ack_height_filter.set_window_length(length);
    }

    fn reset(&mut self, new_height: u64, new_time: RoundTripCount) {
        self.max_ack_height_filter.reset(
            ExtraAckedEvent {
                extra_acked: new_height,
                round: new_time,
                ..Default::default()
            },
            new_time,
        );
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AckPoint {
    ack_time: Option<Instant>,
    total_bytes_acked: u64,
}

#[derive(Debug, Clone, Default)]
struct RecentAckPoints {
    ack_points: [AckPoint; 2],
}

impl RecentAckPoints {
    fn update(&mut self, ack_time: Instant, total_bytes_acked: u64) {
        match self.ack_points[1].ack_time {
            Some(t) if ack_time < t => {
                self.ack_points[1].ack_time = Some(ack_time);
            }
            Some(t) if ack_time > t => {
                self.ack_points[0] = self.ack_points[1];
                self.ack_points[1].ack_time = Some(ack_time);
            }
            None => {
                self.ack_points[1].ack_time = Some(ack_time);
            }
            _ => {}
        }
        self.ack_points[1].total_bytes_acked = total_bytes_acked;
    }

    fn clear(&mut self) {
        self.ack_points = [AckPoint::default(); 2];
    }

    fn most_recent_point(&self) -> AckPoint {
        self.ack_points[1]
    }

    fn less_recent_point(&self) -> AckPoint {
        if self.ack_points[0].total_bytes_acked != 0 {
            self.ack_points[0]
        } else {
            self.ack_points[1]
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ConnectionStateOnSentPacket {
    sent_time: Instant,
    size: u64,
    total_bytes_sent_at_last_acked_packet: u64,
    last_acked_packet_sent_time: Option<Instant>,
    last_acked_packet_ack_time: Option<Instant>,
    send_time_state: SendTimeState,
}

#[derive(Debug, Clone, Copy)]
pub struct CongestionEventSample {
    pub sample_max_bandwidth: Bandwidth,
    pub sample_is_app_limited: bool,
    pub sample_rtt: Duration,
    pub sample_max_inflight: u64,
    pub last_packet_send_state: SendTimeState,
    pub extra_acked: u64,
}

impl Default for CongestionEventSample {
    fn default() -> Self {
        Self {
            sample_max_bandwidth: Bandwidth::ZERO,
            sample_is_app_limited: false,
            sample_rtt: INF_RTT,
            sample_max_inflight: 0,
            last_packet_send_state: SendTimeState::default(),
            extra_acked: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BandwidthSampler {
    total_bytes_sent: u64,
    total_bytes_acked: u64,
    total_bytes_lost: u64,
    total_bytes_neutered: u64,
    total_bytes_sent_at_last_acked_packet: u64,
    last_acked_packet_sent_time: Option<Instant>,
    last_acked_packet_ack_time: Option<Instant>,
    last_sent_packet: Option<u64>,
    last_acked_packet: Option<u64>,
    is_app_limited: bool,
    end_of_app_limited_phase: Option<u64>,
    connection_state_map: PacketNumberIndexedQueue<ConnectionStateOnSentPacket>,
    recent_ack_points: RecentAckPoints,
    a0_candidates: RingBuffer<AckPoint>,
    pub max_ack_height_tracker: MaxAckHeightTracker,
    total_bytes_acked_after_last_ack_event: u64,
    overestimate_avoidance: bool,
    limit_max_ack_height_tracker_by_send_rate: bool,
}

impl BandwidthSampler {
    pub fn new(max_ack_height_tracker_window_length: RoundTripCount) -> Self {
        let mut a0_candidates = RingBuffer::default();
        a0_candidates.init(DEFAULT_CANDIDATES_BUFFER_SIZE);
        Self {
            total_bytes_sent: 0,
            total_bytes_acked: 0,
            total_bytes_lost: 0,
            total_bytes_neutered: 0,
            total_bytes_sent_at_last_acked_packet: 0,
            last_acked_packet_sent_time: None,
            last_acked_packet_ack_time: None,
            last_sent_packet: None,
            last_acked_packet: None,
            is_app_limited: false,
            end_of_app_limited_phase: None,
            connection_state_map: PacketNumberIndexedQueue::new(
                DEFAULT_CONNECTION_STATE_MAP_QUEUE_SIZE,
            ),
            recent_ack_points: RecentAckPoints::default(),
            a0_candidates,
            max_ack_height_tracker: MaxAckHeightTracker::new(max_ack_height_tracker_window_length),
            total_bytes_acked_after_last_ack_event: 0,
            overestimate_avoidance: false,
            limit_max_ack_height_tracker_by_send_rate: false,
        }
    }

    pub fn max_ack_height(&self) -> u64 {
        self.max_ack_height_tracker.get()
    }

    pub fn set_max_ack_height_tracker_window_length(&mut self, length: RoundTripCount) {
        self.max_ack_height_tracker.set_filter_window_length(length);
    }

    pub fn reset_max_ack_height_tracker(&mut self, new_height: u64, new_time: RoundTripCount) {
        self.max_ack_height_tracker.reset(new_height, new_time);
    }

    pub fn set_start_new_aggregation_epoch_after_full_round(&mut self, value: bool) {
        self.max_ack_height_tracker
            .start_new_aggregation_epoch_after_full_round = value;
    }

    pub fn set_limit_max_ack_height_tracker_by_send_rate(&mut self, value: bool) {
        self.limit_max_ack_height_tracker_by_send_rate = value;
    }

    pub fn set_reduce_extra_acked_on_bandwidth_increase(&mut self, value: bool) {
        self.max_ack_height_tracker
            .reduce_extra_acked_on_bandwidth_increase = value;
    }

    pub fn enable_overestimate_avoidance(&mut self) {
        if self.overestimate_avoidance {
            return;
        }
        self.overestimate_avoidance = true;
        self.max_ack_height_tracker
            .ack_aggregation_bandwidth_threshold = 2.0;
    }

    pub fn is_overestimate_avoidance_enabled(&self) -> bool {
        self.overestimate_avoidance
    }

    pub fn on_packet_sent(
        &mut self,
        sent_time: Instant,
        packet_number: u64,
        bytes: u64,
        bytes_in_flight: u64,
        is_retransmittable: bool,
    ) {
        self.last_sent_packet = Some(packet_number);
        if !is_retransmittable {
            return;
        }
        self.total_bytes_sent += bytes;
        if bytes_in_flight == 0 {
            self.last_acked_packet_ack_time = Some(sent_time);
            if self.overestimate_avoidance {
                self.recent_ack_points.clear();
                self.recent_ack_points
                    .update(sent_time, self.total_bytes_acked);
                self.a0_candidates.clear();
                let point = self.recent_ack_points.most_recent_point();
                self.a0_candidates.push_back(point);
            }
            self.total_bytes_sent_at_last_acked_packet = self.total_bytes_sent;
            self.last_acked_packet_sent_time = Some(sent_time);
        }
        let state = ConnectionStateOnSentPacket {
            sent_time,
            size: bytes,
            total_bytes_sent_at_last_acked_packet: self.total_bytes_sent_at_last_acked_packet,
            last_acked_packet_sent_time: self.last_acked_packet_sent_time,
            last_acked_packet_ack_time: self.last_acked_packet_ack_time,
            send_time_state: SendTimeState {
                is_valid: true,
                is_app_limited: self.is_app_limited,
                total_bytes_sent: self.total_bytes_sent,
                total_bytes_acked: self.total_bytes_acked,
                total_bytes_lost: self.total_bytes_lost,
                bytes_in_flight: bytes_in_flight + bytes,
            },
        };
        self.connection_state_map.emplace(packet_number, state);
    }

    /// Ack-batch form of Go `OnCongestionEvent` (see module doc).
    pub fn on_congestion_event(
        &mut self,
        ack_time: Instant,
        largest_acked_packet: Option<u64>,
        acked_bytes: u64,
        max_bandwidth: Bandwidth,
        est_bandwidth_upper_bound: Bandwidth,
        round_trip_count: RoundTripCount,
    ) -> CongestionEventSample {
        let mut event_sample = CongestionEventSample::default();
        let Some(largest) = largest_acked_packet else {
            return event_sample;
        };
        let sample = self.on_packet_acknowledged(ack_time, largest, acked_bytes);
        if !sample.state_at_send.is_valid {
            return event_sample;
        }
        if !sample.rtt.is_zero() {
            event_sample.sample_rtt = event_sample.sample_rtt.min(sample.rtt);
        }
        event_sample.sample_max_bandwidth = sample.bandwidth;
        event_sample.sample_is_app_limited = sample.state_at_send.is_app_limited;
        event_sample.sample_max_inflight =
            self.total_bytes_acked - sample.state_at_send.total_bytes_acked;
        event_sample.last_packet_send_state = sample.state_at_send;

        let is_new_max_bandwidth = event_sample.sample_max_bandwidth > max_bandwidth;
        let mut max_bandwidth = max_bandwidth.max(event_sample.sample_max_bandwidth);
        if self.limit_max_ack_height_tracker_by_send_rate && sample.send_rate != Bandwidth::INF {
            max_bandwidth = max_bandwidth.max(sample.send_rate);
        }
        event_sample.extra_acked = self.on_ack_event_end(
            est_bandwidth_upper_bound.min(max_bandwidth),
            is_new_max_bandwidth,
            round_trip_count,
        );
        event_sample
    }

    pub fn on_packet_lost(&mut self, bytes_lost: u64) {
        self.total_bytes_lost += bytes_lost;
    }

    pub fn on_packet_neutered(&mut self, packet_number: u64) {
        if let Some(entry) = self.connection_state_map.remove(packet_number) {
            self.total_bytes_neutered += entry.size;
        }
    }

    pub fn on_app_limited(&mut self) {
        self.is_app_limited = true;
        self.end_of_app_limited_phase = self.last_sent_packet;
    }

    pub fn remove_obsolete_packets(&mut self, least_unacked: u64) {
        self.connection_state_map.remove_up_to(least_unacked);
    }

    pub fn total_bytes_sent(&self) -> u64 {
        self.total_bytes_sent
    }

    pub fn total_bytes_lost(&self) -> u64 {
        self.total_bytes_lost
    }

    pub fn total_bytes_acked(&self) -> u64 {
        self.total_bytes_acked
    }

    pub fn total_bytes_neutered(&self) -> u64 {
        self.total_bytes_neutered
    }

    pub fn is_app_limited(&self) -> bool {
        self.is_app_limited
    }

    fn choose_a0_point(&mut self, total_bytes_acked: u64) -> Option<AckPoint> {
        if self.a0_candidates.is_empty() {
            return None;
        }
        if self.a0_candidates.len() == 1 {
            return Some(*self.a0_candidates.front());
        }
        for i in 1..self.a0_candidates.len() {
            if self.a0_candidates.offset(i).total_bytes_acked > total_bytes_acked {
                let a0 = *self.a0_candidates.offset(i - 1);
                for _ in 0..i.saturating_sub(1) {
                    self.a0_candidates.pop_front();
                }
                return Some(a0);
            }
        }
        let a0 = *self.a0_candidates.back();
        for _ in 0..self.a0_candidates.len() - 1 {
            self.a0_candidates.pop_front();
        }
        Some(a0)
    }

    fn on_packet_acknowledged(
        &mut self,
        ack_time: Instant,
        packet_number: u64,
        acked_bytes: u64,
    ) -> BandwidthSample {
        let mut sample = BandwidthSample::default();
        self.last_acked_packet = Some(packet_number);
        let Some(sent_packet) = self.connection_state_map.get_entry(packet_number).copied() else {
            // Still account the acked bytes so totals stay sane
            // when the entry was already pruned.
            self.total_bytes_acked += acked_bytes;
            self.last_acked_packet_ack_time = Some(ack_time);
            return sample;
        };
        self.total_bytes_acked += acked_bytes;
        self.total_bytes_sent_at_last_acked_packet = sent_packet.send_time_state.total_bytes_sent;
        self.last_acked_packet_sent_time = Some(sent_packet.sent_time);
        self.last_acked_packet_ack_time = Some(ack_time);
        if self.overestimate_avoidance {
            self.recent_ack_points
                .update(ack_time, self.total_bytes_acked);
        }
        if self.is_app_limited
            && (self.end_of_app_limited_phase.is_none()
                || Some(packet_number) > self.end_of_app_limited_phase)
        {
            self.is_app_limited = false;
        }
        let Some(last_acked_sent_time) = sent_packet.last_acked_packet_sent_time else {
            return sample;
        };
        let mut send_rate = Bandwidth::INF;
        if sent_packet.sent_time > last_acked_sent_time {
            send_rate = Bandwidth::from_delta(
                sent_packet.send_time_state.total_bytes_sent
                    - sent_packet.total_bytes_sent_at_last_acked_packet,
                sent_packet.sent_time - last_acked_sent_time,
            );
        }
        let a0 = if self.overestimate_avoidance {
            self.choose_a0_point(sent_packet.send_time_state.total_bytes_acked)
        } else {
            None
        }
        .unwrap_or(AckPoint {
            ack_time: sent_packet.last_acked_packet_ack_time,
            total_bytes_acked: sent_packet.send_time_state.total_bytes_acked,
        });
        let Some(a0_time) = a0.ack_time else {
            return sample;
        };
        if ack_time <= a0_time {
            return sample;
        }
        let ack_rate = Bandwidth::from_delta(
            self.total_bytes_acked - a0.total_bytes_acked,
            ack_time - a0_time,
        );
        sample.bandwidth = send_rate.min(ack_rate);
        sample.rtt = ack_time.saturating_duration_since(sent_packet.sent_time);
        sample.send_rate = send_rate;
        sample.state_at_send = sent_packet.send_time_state;
        sample
    }

    fn on_ack_event_end(
        &mut self,
        bandwidth_estimate: Bandwidth,
        is_new_max_bandwidth: bool,
        round_trip_count: RoundTripCount,
    ) -> u64 {
        let newly_acked = self.total_bytes_acked - self.total_bytes_acked_after_last_ack_event;
        if newly_acked == 0 {
            return 0;
        }
        self.total_bytes_acked_after_last_ack_event = self.total_bytes_acked;
        let ack_time = self.last_acked_packet_ack_time.unwrap_or_else(Instant::now);
        let extra = self.max_ack_height_tracker.update(
            bandwidth_estimate,
            is_new_max_bandwidth,
            round_trip_count,
            self.last_sent_packet,
            self.last_acked_packet,
            ack_time,
            newly_acked,
        );
        if self.overestimate_avoidance && extra == 0 {
            let point = self.recent_ack_points.less_recent_point();
            self.a0_candidates.push_back(point);
        }
        extra
    }
}
