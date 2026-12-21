//! Port of Go `congestion/utils.go` plus the quinn wiring Go
//! gets from quic-go's `Conn.SetCongestionControl`.
//!
//! Go swaps the sender after HTTP/3 auth, when the peer's
//! `Hysteria-CC-RX` rate is known. Quinn fixes the controller
//! factory in `TransportConfig` before connecting and has no
//! swap API, so each connection gets a [`CongestionHandle`]:
//! the factory builds a controller delegating to shared
//! state that starts as cubic (quic-go's default sender, and
//! what Go's `"reno"` case leaves in place) and is replaced
//! after auth with BBR/Brutal exactly where Go calls
//! `UseBBR`/`UseBrutal`. Server connections each get their
//! own handle via `Incoming::accept_with`, so rates do not
//! cross between clients.

use std::any::Any;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{
    Controller, ControllerFactory, ControllerMetrics, Cubic, CubicConfig,
};

use super::bbr::bbr_sender::{BbrSender, Profile, get_initial_packet_size, parse_profile};
use super::brutal::brutal::BrutalSender;
use crate::transport::internet::config_pb::QuicParams;

pub const TYPE_BBR: &str = "bbr";
pub const TYPE_RENO: &str = "reno";

/// Go `NormalizeType`.
pub fn normalize_type(congestion_type: &str) -> Result<String, String> {
    match congestion_type.to_ascii_lowercase().as_str() {
        "" | TYPE_BBR => Ok(TYPE_BBR.to_string()),
        TYPE_RENO => Ok(TYPE_RENO.to_string()),
        _ => Err(format!("unsupported congestion type {congestion_type:?}")),
    }
}

/// Go `NormalizeBBRProfile`.
pub fn normalize_bbr_profile(profile: &str) -> Result<String, String> {
    Ok(parse_profile(profile)?.as_str().to_string())
}

/// Go `seedPacketSize`: never seed BBR above the size QUIC
/// itself starts at.
pub fn seed_packet_size(quic_size: u64, by_addr: u64) -> u64 {
    if quic_size == 0 {
        return by_addr;
    }
    quic_size.min(by_addr)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionChoice {
    /// Go `"reno"`: leave the default sender (cubic).
    Reno,
    Bbr(Profile),
    Brutal {
        tx: u64,
        disable_loss_compensation: bool,
    },
}

fn profile_of(params: &QuicParams) -> Result<Profile, String> {
    parse_profile(&params.bbr_profile)
}

/// Client selection, Go `dialer.go` switch after auth.
/// `remote_rx` is the server's `Hysteria-CC-RX` header.
/// Unknown congestion is an error here; Go panics.
pub fn client_choice(params: &QuicParams, remote_rx: u64) -> Result<CongestionChoice, String> {
    match params.congestion.as_str() {
        "reno" => Ok(CongestionChoice::Reno),
        "bbr" => Ok(CongestionChoice::Bbr(profile_of(params)?)),
        "" | "brutal" => {
            let mut tx = params.brutal_up;
            if tx == 0 {
                Ok(CongestionChoice::Bbr(profile_of(params)?))
            } else {
                if remote_rx > 0 {
                    tx = tx.min(remote_rx);
                }
                Ok(CongestionChoice::Brutal {
                    tx,
                    disable_loss_compensation: params.brutal_disable_loss_compensation,
                })
            }
        }
        "force-brutal" => Ok(CongestionChoice::Brutal {
            tx: params.brutal_up,
            disable_loss_compensation: params.brutal_disable_loss_compensation,
        }),
        other => Err(format!("unknown congestion control: {other}")),
    }
}

/// Server selection, Go `hub.go` switch on auth.
/// `remote_rx` is the client's `Hysteria-CC-RX` header.
pub fn server_choice(params: &QuicParams, remote_rx: u64) -> Result<CongestionChoice, String> {
    match params.congestion.as_str() {
        "reno" => Ok(CongestionChoice::Reno),
        "bbr" => Ok(CongestionChoice::Bbr(profile_of(params)?)),
        "" | "brutal" => {
            if remote_rx == 0 {
                Ok(CongestionChoice::Bbr(profile_of(params)?))
            } else {
                let mut tx = remote_rx;
                if params.brutal_up > 0 {
                    tx = tx.min(params.brutal_up);
                }
                Ok(CongestionChoice::Brutal {
                    tx,
                    disable_loss_compensation: params.brutal_disable_loss_compensation,
                })
            }
        }
        "force-brutal" => Ok(CongestionChoice::Brutal {
            tx: params.brutal_up,
            disable_loss_compensation: params.brutal_disable_loss_compensation,
        }),
        other => Err(format!("unknown congestion control: {other}")),
    }
}

/// XHTTP selection, Go splithttp dialer/hub switch (both
/// sides identical): reno leaves the default sender,
/// ""/bbr is BBR, force-brutal is Brutal at BrutalUp.
/// "brutal" hits Go's `panic(quicParams.Congestion)`; here
/// it is an error instead of crashing the process.
pub fn xhttp_choice(params: &QuicParams) -> Result<CongestionChoice, String> {
    match params.congestion.as_str() {
        "reno" => Ok(CongestionChoice::Reno),
        "" | "bbr" => Ok(CongestionChoice::Bbr(profile_of(params)?)),
        "force-brutal" => Ok(CongestionChoice::Brutal {
            tx: params.brutal_up,
            disable_loss_compensation: params.brutal_disable_loss_compensation,
        }),
        other => Err(format!("unknown congestion control: {other}")),
    }
}

/// MASQUE selection, Go masque dialer/hub switch (both sides
/// identical, increment 237): reno leaves the default sender,
/// ""/bbr/"brutal" is BBR (plain "brutal" is not Brutal here,
/// unlike hysteria), force-brutal is Brutal at BrutalUp.
/// Go casts the profile string without parsing
/// (`bbr.Profile(quicParams.BbrProfile)`), so an unknown
/// profile falls back to the standard config in
/// `configForProfile` instead of erroring; JSON conf build
/// already rejects unknown profiles before this point.
pub fn masque_choice(params: &QuicParams) -> Result<CongestionChoice, String> {
    match params.congestion.as_str() {
        "reno" => Ok(CongestionChoice::Reno),
        "" | "bbr" | "brutal" => Ok(CongestionChoice::Bbr(
            profile_of(params).unwrap_or(Profile::Standard),
        )),
        "force-brutal" => Ok(CongestionChoice::Brutal {
            tx: params.brutal_up,
            disable_loss_compensation: params.brutal_disable_loss_compensation,
        }),
        other => Err(format!("unknown congestion control: {other}")),
    }
}

/// Go `UseConfigured`: reno leaves the default, else BBR.
pub fn configured_choice(
    congestion_type: &str,
    bbr_profile: &str,
) -> Result<CongestionChoice, String> {
    match congestion_type {
        TYPE_RENO => Ok(CongestionChoice::Reno),
        _ => Ok(CongestionChoice::Bbr(parse_profile(bbr_profile)?)),
    }
}

/// Validate congestion/profile early (conf build already
/// does for JSON; this covers prost-built params).
pub fn validate(params: &QuicParams) -> Result<(), String> {
    match params.congestion.as_str() {
        "" | "brutal" | "reno" | "bbr" | "force-brutal" => {}
        other => return Err(format!("unknown congestion control: {other}")),
    }
    profile_of(params)?;
    Ok(())
}

enum Kind {
    Cubic(Box<Cubic>),
    Bbr(Box<BbrSender>),
    Brutal(Box<BrutalSender>),
}

struct State {
    kind: Kind,
    mtu: u16,
    choice: Option<CongestionChoice>,
}

/// Per-connection congestion state shared between the quinn
/// controller and the auth handler that swaps it.
#[derive(Clone)]
pub struct CongestionHandle {
    state: Arc<Mutex<State>>,
}

impl CongestionHandle {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                kind: Kind::Cubic(Box::new(Cubic::new(
                    Arc::new(CubicConfig::default()),
                    Instant::now(),
                    1200,
                ))),
                mtu: 1200,
                choice: None,
            })),
        }
    }

    /// Go `UseBBR` / `UseBrutal` / reno no-op, after auth.
    pub fn apply(&self, choice: CongestionChoice) {
        let mut state = self.state.lock().unwrap();
        let mtu = state.mtu as u64;
        state.choice = Some(choice);
        state.kind = match choice {
            CongestionChoice::Reno => Kind::Cubic(Box::new(Cubic::new(
                Arc::new(CubicConfig::default()),
                Instant::now(),
                state.mtu,
            ))),
            CongestionChoice::Bbr(profile) => {
                let seed = seed_packet_size(mtu, get_initial_packet_size(true));
                Kind::Bbr(Box::new(BbrSender::new(seed, profile)))
            }
            CongestionChoice::Brutal {
                tx,
                disable_loss_compensation,
            } => {
                let mut sender = BrutalSender::new(tx, disable_loss_compensation);
                sender.set_max_datagram_size(mtu);
                Kind::Brutal(Box::new(sender))
            }
        };
    }

    pub fn choice(&self) -> Option<CongestionChoice> {
        self.state.lock().unwrap().choice
    }

    pub fn factory(&self) -> Arc<dyn ControllerFactory + Send + Sync> {
        Arc::new(DynamicFactory {
            handle: self.clone(),
        })
    }
}

impl Default for CongestionHandle {
    fn default() -> Self {
        Self::new()
    }
}

struct DynamicFactory {
    handle: CongestionHandle,
}

impl ControllerFactory for DynamicFactory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        {
            let mut state = self.handle.state.lock().unwrap();
            state.mtu = current_mtu;
            if let Kind::Bbr(bbr) = &mut state.kind {
                bbr.set_max_datagram_size(current_mtu as u64);
            }
        }
        Box::new(DynamicController {
            handle: self.handle.clone(),
        })
    }
}

struct DynamicController {
    handle: CongestionHandle,
}

impl Controller for DynamicController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let mut state = self.handle.state.lock().unwrap();
        match &mut state.kind {
            Kind::Cubic(c) => c.on_sent(now, bytes, last_packet_number),
            Kind::Bbr(b) => b.on_sent(now, bytes, last_packet_number),
            Kind::Brutal(b) => b.on_sent(now, bytes, last_packet_number),
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let mut state = self.handle.state.lock().unwrap();
        match &mut state.kind {
            Kind::Cubic(c) => c.on_ack(now, sent, bytes, app_limited, rtt),
            Kind::Bbr(b) => b.on_ack(now, sent, bytes, app_limited, rtt),
            Kind::Brutal(b) => b.on_ack(now, sent, bytes, app_limited, rtt),
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let mut state = self.handle.state.lock().unwrap();
        match &mut state.kind {
            Kind::Cubic(c) => c.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked),
            Kind::Bbr(b) => b.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked),
            Kind::Brutal(b) => b.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked),
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let mut state = self.handle.state.lock().unwrap();
        match &mut state.kind {
            Kind::Cubic(c) => {
                c.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes)
            }
            Kind::Bbr(b) => b.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes),
            Kind::Brutal(b) => {
                b.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes)
            }
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let mut state = self.handle.state.lock().unwrap();
        state.mtu = new_mtu;
        match &mut state.kind {
            Kind::Cubic(c) => c.on_mtu_update(new_mtu),
            Kind::Bbr(b) => b.on_mtu_update(new_mtu),
            Kind::Brutal(b) => b.on_mtu_update(new_mtu),
        }
    }

    fn window(&self) -> u64 {
        let state = self.handle.state.lock().unwrap();
        match &state.kind {
            Kind::Cubic(c) => c.window(),
            Kind::Bbr(b) => b.window(),
            Kind::Brutal(b) => b.window(),
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let state = self.handle.state.lock().unwrap();
        match &state.kind {
            Kind::Cubic(c) => c.metrics(),
            Kind::Bbr(b) => b.metrics(),
            Kind::Brutal(b) => b.metrics(),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        // Path migration clone shares the connection state,
        // like Go's single sender per connection.
        Box::new(DynamicController {
            handle: self.handle.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        let state = self.handle.state.lock().unwrap();
        match &state.kind {
            Kind::Cubic(c) => c.initial_window(),
            Kind::Bbr(b) => b.initial_window(),
            Kind::Brutal(b) => b.initial_window(),
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Effective quicParams with Go dialer/hub defaults applied
/// when the whole message is absent.
pub fn effective_params(params: Option<&QuicParams>) -> QuicParams {
    match params {
        Some(p) => p.clone(),
        None => QuicParams {
            bbr_profile: Profile::Standard.as_str().to_string(),
            ..Default::default()
        },
    }
}

const DEFAULT_STREAM_WINDOW: u64 = 8_388_608;
const DEFAULT_CONN_WINDOW: u64 = 8_388_608 * 5 / 2;

/// Build the quinn `TransportConfig` from quicParams,
/// following Go `dialer.go`/`hub.go` quic.Config defaults.
/// Client ChromeParrot (increment 235, default unless
/// disableChromeParrot) pins idle 30s, stream window
/// 6,291,456, conn window 15,728,640, bidi 100, uni 103,
/// initial/min MTU 1250, overriding caller quicParams exactly
/// like Go populateConfig. Quinn limits recorded honestly:
/// receive windows have no separate max cap (quinn grows them
/// itself) and stateless-reset disabling has no equivalent.
pub fn transport_config(
    params: &QuicParams,
    server: bool,
    handle: &CongestionHandle,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    let stream_window = if params.init_stream_receive_window == 0 {
        DEFAULT_STREAM_WINDOW
    } else {
        params.init_stream_receive_window
    };
    let conn_window = if params.init_conn_receive_window == 0 {
        DEFAULT_CONN_WINDOW
    } else {
        params.init_conn_receive_window
    };
    transport.stream_receive_window((stream_window.min(u32::MAX as u64) as u32).into());
    transport.receive_window((conn_window.min(u32::MAX as u64) as u32).into());
    let idle = if params.max_idle_timeout == 0 {
        30
    } else {
        params.max_idle_timeout.max(0) as u64
    };
    transport.max_idle_timeout(
        Duration::from_secs(idle)
            .try_into()
            .ok()
            .map(Some)
            .unwrap_or(None),
    );
    if !server && params.keep_alive_period > 0 {
        transport.keep_alive_interval(Some(Duration::from_secs(params.keep_alive_period as u64)));
    }
    let mtu_discovery_disabled = params.disable_path_mtu_discovery
        || !cfg!(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos"
        ));
    if mtu_discovery_disabled {
        transport.mtu_discovery_config(None);
    }
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    if server {
        let max_incoming = if params.max_incoming_streams == 0 {
            1024
        } else {
            params.max_incoming_streams.max(0) as u64
        };
        transport.max_concurrent_bidi_streams((max_incoming.min(u32::MAX as u64) as u32).into());
    } else {
        transport.max_concurrent_bidi_streams(0u32.into());
    }
    transport.max_concurrent_uni_streams(100u32.into());
    transport.enable_segmentation_offload(!params.disable_gso);
    transport.congestion_controller_factory(handle.factory());
    if !server && !params.disable_chrome_parrot {
        transport.chrome_parrot(true);
        transport.stream_receive_window(6_291_456u32.into());
        transport.receive_window(15_728_640u32.into());
        transport.max_idle_timeout(
            Duration::from_secs(30)
                .try_into()
                .ok()
                .map(Some)
                .unwrap_or(None),
        );
        transport.max_concurrent_bidi_streams(100u32.into());
        transport.max_concurrent_uni_streams(103u32.into());
        transport.initial_mtu(1250);
        transport.min_mtu(1250);
    }
    transport
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(congestion: &str, up: u64) -> QuicParams {
        QuicParams {
            congestion: congestion.into(),
            bbr_profile: "standard".into(),
            brutal_up: up,
            ..Default::default()
        }
    }

    #[test]
    fn client_selection_matches_go_dialer() {
        // reno leaves default sender regardless of rates.
        assert_eq!(
            client_choice(&params("reno", 1_000_000), 500_000).unwrap(),
            CongestionChoice::Reno
        );
        assert_eq!(
            client_choice(&params("bbr", 0), 0).unwrap(),
            CongestionChoice::Bbr(Profile::Standard)
        );
        // ""/brutal with no BrutalUp -> BBR.
        assert_eq!(
            client_choice(&params("", 0), 500_000).unwrap(),
            CongestionChoice::Bbr(Profile::Standard)
        );
        // Brutal capped by server CC-RX.
        assert_eq!(
            client_choice(&params("brutal", 1_000_000), 400_000).unwrap(),
            CongestionChoice::Brutal {
                tx: 400_000,
                disable_loss_compensation: false
            }
        );
        // No CC-RX -> uncapped.
        assert_eq!(
            client_choice(&params("", 1_000_000), 0).unwrap(),
            CongestionChoice::Brutal {
                tx: 1_000_000,
                disable_loss_compensation: false
            }
        );
        // force-brutal ignores CC-RX.
        assert_eq!(
            client_choice(&params("force-brutal", 1_000_000), 400_000).unwrap(),
            CongestionChoice::Brutal {
                tx: 1_000_000,
                disable_loss_compensation: false
            }
        );
        assert!(client_choice(&params("cubic", 0), 0).is_err());
    }

    #[test]
    fn server_selection_matches_go_hub() {
        assert_eq!(
            server_choice(&params("reno", 0), 500_000).unwrap(),
            CongestionChoice::Reno
        );
        // Client sent no CC-RX -> BBR.
        assert_eq!(
            server_choice(&params("", 1_000_000), 0).unwrap(),
            CongestionChoice::Bbr(Profile::Standard)
        );
        // Brutal at client rate, capped by server BrutalUp.
        assert_eq!(
            server_choice(&params("brutal", 300_000), 500_000).unwrap(),
            CongestionChoice::Brutal {
                tx: 300_000,
                disable_loss_compensation: false
            }
        );
        assert_eq!(
            server_choice(&params("brutal", 0), 500_000).unwrap(),
            CongestionChoice::Brutal {
                tx: 500_000,
                disable_loss_compensation: false
            }
        );
        assert_eq!(
            server_choice(&params("force-brutal", 700_000), 500_000).unwrap(),
            CongestionChoice::Brutal {
                tx: 700_000,
                disable_loss_compensation: false
            }
        );
        assert!(server_choice(&params("nope", 0), 0).is_err());
    }

    #[test]
    fn xhttp_selection_matches_go_splithttp() {
        assert_eq!(
            xhttp_choice(&params("reno", 1_000_000)).unwrap(),
            CongestionChoice::Reno
        );
        assert_eq!(
            xhttp_choice(&params("", 1_000_000)).unwrap(),
            CongestionChoice::Bbr(Profile::Standard)
        );
        assert_eq!(
            xhttp_choice(&params("bbr", 0)).unwrap(),
            CongestionChoice::Bbr(Profile::Standard)
        );
        assert_eq!(
            xhttp_choice(&params("force-brutal", 1_000_000)).unwrap(),
            CongestionChoice::Brutal {
                tx: 1_000_000,
                disable_loss_compensation: false
            }
        );
        // Go panics on "brutal" in splithttp; error here.
        assert!(xhttp_choice(&params("brutal", 1_000_000)).is_err());
    }

    #[test]
    fn masque_selection_matches_go_masque() {
        assert_eq!(
            masque_choice(&params("reno", 1_000_000)).unwrap(),
            CongestionChoice::Reno
        );
        // ""/bbr/brutal all BBR in masque, even with BrutalUp.
        for name in ["", "bbr", "brutal"] {
            assert_eq!(
                masque_choice(&params(name, 1_000_000)).unwrap(),
                CongestionChoice::Bbr(Profile::Standard),
                "{name}"
            );
        }
        assert_eq!(
            masque_choice(&params("force-brutal", 1_000_000)).unwrap(),
            CongestionChoice::Brutal {
                tx: 1_000_000,
                disable_loss_compensation: false
            }
        );
        assert_eq!(
            masque_choice(&params("cubic", 0)).unwrap_err(),
            "unknown congestion control: cubic"
        );
        // Unknown profile falls back to standard like Go's
        // unparsed bbr.Profile cast.
        let mut bogus = params("bbr", 0);
        bogus.bbr_profile = "bogus".into();
        assert_eq!(
            masque_choice(&bogus).unwrap(),
            CongestionChoice::Bbr(Profile::Standard)
        );
    }

    #[test]
    fn normalize_and_seed_match_go() {
        assert_eq!(normalize_type("").unwrap(), "bbr");
        assert_eq!(normalize_type("BBR").unwrap(), "bbr");
        assert_eq!(normalize_type("Reno").unwrap(), "reno");
        assert_eq!(
            normalize_type("brutal").unwrap_err(),
            "unsupported congestion type \"brutal\""
        );
        assert_eq!(normalize_bbr_profile("").unwrap(), "standard");
        assert_eq!(seed_packet_size(0, 1252), 1252);
        assert_eq!(seed_packet_size(1200, 1252), 1200);
        assert_eq!(seed_packet_size(1400, 1252), 1252);
    }

    #[test]
    fn handle_swaps_after_auth() {
        let handle = CongestionHandle::new();
        assert_eq!(handle.choice(), None);
        handle.apply(CongestionChoice::Brutal {
            tx: 125_000,
            disable_loss_compensation: false,
        });
        assert_eq!(
            handle.choice(),
            Some(CongestionChoice::Brutal {
                tx: 125_000,
                disable_loss_compensation: false
            })
        );
    }
}
