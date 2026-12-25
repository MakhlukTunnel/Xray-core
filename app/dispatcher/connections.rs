//! Live connection registry for the dispatcher (Android FFI
//! connection snapshot / traffic totals; no Go equivalent, the
//! relay behavior itself is unchanged).
//!
//! Every dispatched stream and packet connection registers
//! here as `opening`, becomes `active` once the outbound
//! connects, and moves to a bounded closed history when it
//! ends. Per-connection payload counters are atomics updated
//! by the relay; the registry mutex is only taken on
//! open/active/close/snapshot. The registry lives behind an
//! `Arc` inside `DefaultDispatcher`, so scoped dispatcher
//! clones (inbound local/gateway) share one registry.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::common::net::{Address, Destination, Network};
use crate::features::stats::Counter;

/// Closed connections kept for the snapshot history.
pub const CLOSED_HISTORY_LIMIT: usize = 128;
/// Removed-user tombstones: bounded count + TTL so a long-lived
/// server cannot accumulate them without limit.
const REMOVED_USER_LIMIT: usize = 4096;
const REMOVED_USER_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

const STATE_OPENING: u8 = 0;
const STATE_ACTIVE: u8 = 1;
const STATE_CLOSED: u8 = 2;

fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct Entry {
    id: u64,
    state: AtomicU8,
    inbound_tag: Option<String>,
    user_email: Mutex<Option<String>>,
    outbound_tag: Mutex<Option<String>>,
    destination: Mutex<(Network, &'static str, String, u16)>,
    started_unix_ms: u64,
    /// Outbound connected (diagnostic open duration); 0 while opening.
    active_unix_ms: AtomicU64,
    closed_unix_ms: AtomicU64,
    uplink: Arc<Counter>,
    downlink: Arc<Counter>,
    /// Host asked to close this connection (accounting).
    host_closed: AtomicBool,
    /// Accounting `opened` already counted for this entry.
    accounting_opened: AtomicBool,
    finished: AtomicBool,
    cancel: tokio_util::sync::CancellationToken,
    /// Packet connections: closes the inner connector so a
    /// pending recv wakes up. Streams rely on `cancel`.
    closer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Entry {
    fn info(&self) -> ConnectionInfo {
        let closed = self.closed_unix_ms.load(Ordering::SeqCst);
        let destination = self.destination.lock().unwrap().clone();
        ConnectionInfo {
            id: self.id,
            state: match self.state.load(Ordering::SeqCst) {
                STATE_OPENING => "opening",
                STATE_ACTIVE => "active",
                _ => "closed",
            },
            inbound_tag: self.inbound_tag.clone(),
            outbound_tag: self.outbound_tag.lock().unwrap().clone(),
            network: match destination.0 {
                Network::Udp => "udp",
                _ => "tcp",
            },
            address_type: destination.1,
            address: destination.2,
            port: destination.3,
            started_unix_ms: self.started_unix_ms,
            active_unix_ms: {
                let active = self.active_unix_ms.load(Ordering::SeqCst);
                (active != 0).then_some(active)
            },
            closed_unix_ms: (closed != 0).then_some(closed),
            uplink_bytes: self.uplink.value().max(0) as u64,
            downlink_bytes: self.downlink.value().max(0) as u64,
        }
    }
}

#[derive(Default)]
struct Accounting {
    opened: u64,
    completed: u64,
    host_closed: u64,
    /// Completed connections only; live bytes are summed from
    /// the live entries at snapshot time.
    uplink_bytes: u64,
    downlink_bytes: u64,
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    revision: u64,
    live: HashMap<u64, Arc<Entry>>,
    closed: VecDeque<Arc<Entry>>,
    accounting: HashMap<Option<String>, Accounting>,
    completed_uplink: u64,
    completed_downlink: u64,
    /// Users removed via the HandlerService gRPC API, keyed by
    /// (inbound tag, canonical email). A dispatch registering
    /// for a removed user starts pre-cancelled, so carriers
    /// that outlive the removal (mux, SSH, QUIC sessions)
    /// cannot open new child connections for that user.
    /// Cleared when the user is re-added or the inbound is
    /// removed/re-added.
    removed_users: HashMap<(String, String), std::time::Instant>,
}

#[derive(Default)]
pub struct ConnectionRegistry {
    inner: Mutex<Inner>,
}

/// One connection as reported to embedders. Field names in
/// [`ConnectionSnapshot::to_json`] match the mtapp schema-1
/// parser (`parseConnectionSnapshot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub id: u64,
    pub state: &'static str,
    pub inbound_tag: Option<String>,
    pub outbound_tag: Option<String>,
    pub network: &'static str,
    pub address_type: &'static str,
    pub address: String,
    pub port: u16,
    pub started_unix_ms: u64,
    pub active_unix_ms: Option<u64>,
    pub closed_unix_ms: Option<u64>,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    pub revision: u64,
    pub connections: Vec<ConnectionInfo>,
    pub closed_connections: Vec<ConnectionInfo>,
}

impl ConnectionSnapshot {
    pub fn to_json(&self) -> String {
        // Serialize borrowed views directly: no Value tree.
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Entry<'a> {
            id: u64,
            state: &'a str,
            inbound_tag: &'a Option<String>,
            outbound_tag: &'a Option<String>,
            network: &'a str,
            address_type: &'a str,
            address: &'a str,
            port: u16,
            started_unix_ms: u64,
            closed_unix_ms: Option<u64>,
            uplink_bytes: u64,
            downlink_bytes: u64,
        }
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Snapshot<'a> {
            schema_version: u32,
            revision: u64,
            connections: Vec<Entry<'a>>,
            closed_connections: Vec<Entry<'a>>,
        }
        fn entry(info: &ConnectionInfo) -> Entry<'_> {
            Entry {
                id: info.id,
                state: info.state,
                inbound_tag: &info.inbound_tag,
                outbound_tag: &info.outbound_tag,
                network: info.network,
                address_type: info.address_type,
                address: &info.address,
                port: info.port,
                started_unix_ms: info.started_unix_ms,
                closed_unix_ms: info.closed_unix_ms,
                uplink_bytes: info.uplink_bytes,
                downlink_bytes: info.downlink_bytes,
            }
        }
        serde_json::to_string(&Snapshot {
            schema_version: 1,
            revision: self.revision,
            connections: self.connections.iter().map(entry).collect(),
            closed_connections: self.closed_connections.iter().map(entry).collect(),
        })
        .unwrap_or_default()
    }
}

/// Per-outbound accounting, mtapp schema-1
/// (`parseOutboundAccountingSnapshot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccounting {
    pub outbound_tag: Option<String>,
    pub opened_connections: u64,
    pub completed_connections: u64,
    pub host_closed_connections: u64,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub active_uplink_bytes: u64,
    pub active_downlink_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccountingSnapshot {
    pub revision: u64,
    pub outbounds: Vec<OutboundAccounting>,
}

impl OutboundAccountingSnapshot {
    pub fn to_json(&self) -> String {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Entry<'a> {
            outbound_tag: &'a Option<String>,
            opened_connections: u64,
            completed_connections: u64,
            host_closed_connections: u64,
            uplink_bytes: u64,
            downlink_bytes: u64,
            active_uplink_bytes: u64,
            active_downlink_bytes: u64,
        }
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Snapshot<'a> {
            schema_version: u32,
            revision: u64,
            outbounds: Vec<Entry<'a>>,
        }
        serde_json::to_string(&Snapshot {
            schema_version: 1,
            revision: self.revision,
            outbounds: self
                .outbounds
                .iter()
                .map(|o| Entry {
                    outbound_tag: &o.outbound_tag,
                    opened_connections: o.opened_connections,
                    completed_connections: o.completed_connections,
                    host_closed_connections: o.host_closed_connections,
                    uplink_bytes: o.uplink_bytes,
                    downlink_bytes: o.downlink_bytes,
                    active_uplink_bytes: o.active_uplink_bytes,
                    active_downlink_bytes: o.active_downlink_bytes,
                })
                .collect(),
        })
        .unwrap_or_default()
    }
}

impl ConnectionRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Register a dispatch as `opening`. The returned guard
    /// closes the entry on drop (or explicit `finish`).
    pub fn open(
        self: &Arc<Self>,
        inbound_tag: &str,
        destination: &Destination,
        user_email: Option<&str>,
    ) -> ConnectionGuard {
        let (address_type, address) = match &destination.address {
            Address::Domain(domain) => ("domain", domain.clone()),
            Address::Ipv4(ip) => ("ip", ip.to_string()),
            Address::Ipv6(ip) => ("ip", ip.to_string()),
        };
        let mut inner = self.inner.lock().unwrap();
        let removed = user_email.is_some_and(|email| {
            inner
                .removed_users
                .get(&(inbound_tag.to_string(), email.to_string()))
                .is_some_and(|at| at.elapsed() < REMOVED_USER_TTL)
        });
        inner.next_id += 1;
        inner.revision += 1;
        let entry = Arc::new(Entry {
            id: inner.next_id,
            state: AtomicU8::new(STATE_OPENING),
            inbound_tag: (!inbound_tag.is_empty()).then(|| inbound_tag.to_string()),
            user_email: Mutex::new(user_email.map(str::to_string)),
            outbound_tag: Mutex::new(None),
            destination: Mutex::new((destination.network, address_type, address, destination.port)),
            started_unix_ms: unix_ms_now(),
            active_unix_ms: AtomicU64::new(0),
            closed_unix_ms: AtomicU64::new(0),
            uplink: Arc::new(Counter::new()),
            downlink: Arc::new(Counter::new()),
            host_closed: AtomicBool::new(false),
            accounting_opened: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            cancel: tokio_util::sync::CancellationToken::new(),
            closer: Mutex::new(None),
        });
        if removed {
            entry.host_closed.store(true, Ordering::SeqCst);
            entry.cancel.cancel();
        }
        inner.live.insert(entry.id, entry.clone());
        ConnectionGuard {
            registry: self.clone(),
            entry,
        }
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        let inner = self.inner.lock().unwrap();
        let mut connections: Vec<ConnectionInfo> = inner.live.values().map(|e| e.info()).collect();
        connections.sort_by_key(|c| c.id);
        ConnectionSnapshot {
            revision: inner.revision,
            connections,
            // Newest first, like a history panel expects.
            closed_connections: inner.closed.iter().rev().map(|e| e.info()).collect(),
        }
    }

    pub fn accounting_snapshot(&self) -> OutboundAccountingSnapshot {
        let inner = self.inner.lock().unwrap();
        let mut active: HashMap<Option<String>, (u64, u64)> = HashMap::new();
        for entry in inner.live.values() {
            let tag = entry.outbound_tag.lock().unwrap().clone();
            let slot = active.entry(tag).or_default();
            slot.0 += entry.uplink.value().max(0) as u64;
            slot.1 += entry.downlink.value().max(0) as u64;
        }
        let mut tags: Vec<Option<String>> = inner.accounting.keys().cloned().collect();
        for tag in active.keys() {
            if !inner.accounting.contains_key(tag) {
                tags.push(tag.clone());
            }
        }
        tags.sort();
        OutboundAccountingSnapshot {
            revision: inner.revision,
            outbounds: tags
                .into_iter()
                .map(|tag| {
                    let done = inner.accounting.get(&tag);
                    let live = active.get(&tag).copied().unwrap_or_default();
                    OutboundAccounting {
                        outbound_tag: tag,
                        opened_connections: done.map_or(0, |a| a.opened),
                        completed_connections: done.map_or(0, |a| a.completed),
                        host_closed_connections: done.map_or(0, |a| a.host_closed),
                        uplink_bytes: done.map_or(0, |a| a.uplink_bytes),
                        downlink_bytes: done.map_or(0, |a| a.downlink_bytes),
                        active_uplink_bytes: live.0,
                        active_downlink_bytes: live.1,
                    }
                })
                .collect(),
        }
    }

    /// Opening + active connections.
    pub fn active_count(&self) -> u64 {
        self.inner.lock().unwrap().live.len() as u64
    }

    /// Completed plus live payload bytes, all outbounds.
    /// Monotonic within one registry lifetime and consistent
    /// with the snapshot entries, unlike the policy-gated
    /// stats counters (which stay available via queryStats).
    pub fn traffic_totals(&self) -> (u64, u64) {
        let inner = self.inner.lock().unwrap();
        let (mut up, mut down) = (inner.completed_uplink, inner.completed_downlink);
        for entry in inner.live.values() {
            up += entry.uplink.value().max(0) as u64;
            down += entry.downlink.value().max(0) as u64;
        }
        (up, down)
    }

    /// Ask a live connection to close. Returns false when the
    /// id is unknown or already closed.
    pub fn close(&self, id: u64) -> bool {
        let entry = {
            let mut inner = self.inner.lock().unwrap();
            let Some(entry) = inner.live.get(&id).cloned() else {
                return false;
            };
            entry.host_closed.store(true, Ordering::SeqCst);
            inner.revision += 1;
            entry
        };
        entry.cancel.cancel();
        if let Some(closer) = entry.closer.lock().unwrap().as_ref() {
            closer();
        }
        true
    }

    /// Ask every live connection to close; returns how many
    /// were asked.
    /// Go #7545: removing an inbound closes its live connections.
    pub fn close_by_inbound(&self, tag: &str) -> u64 {
        let ids: Vec<u64> = self
            .inner
            .lock()
            .unwrap()
            .live
            .values()
            .filter(|e| e.inbound_tag.as_deref() == Some(tag))
            .map(|e| e.id)
            .collect();
        ids.iter().filter(|id| self.close(**id)).count() as u64
    }
    /// Go #7545: removing a user closes that user's live connections
    /// on the inbound (email empty matches only untagged-user conns).
    pub fn close_by_user(&self, inbound_tag: &str, email: &str) -> u64 {
        let ids: Vec<u64> = {
            let mut inner = self.inner.lock().unwrap();
            // Bounded tombstones: expired first, then oldest.
            if inner.removed_users.len() >= REMOVED_USER_LIMIT {
                inner
                    .removed_users
                    .retain(|_, at| at.elapsed() < REMOVED_USER_TTL);
                while inner.removed_users.len() >= REMOVED_USER_LIMIT {
                    let Some(oldest) = inner
                        .removed_users
                        .iter()
                        .min_by_key(|(_, at)| **at)
                        .map(|(key, _)| key.clone())
                    else {
                        break;
                    };
                    inner.removed_users.remove(&oldest);
                }
            }
            inner.removed_users.insert(
                (inbound_tag.to_string(), email.to_string()),
                std::time::Instant::now(),
            );
            inner
                .live
                .values()
                .filter(|e| {
                    e.inbound_tag.as_deref() == Some(inbound_tag)
                        && e.user_email.lock().unwrap().as_deref() == Some(email)
                })
                .map(|e| e.id)
                .collect()
        };
        ids.iter().filter(|id| self.close(**id)).count() as u64
    }
    /// The user exists again (re-added via gRPC): new
    /// dispatches for them are no longer pre-cancelled.
    /// Case-insensitive so a re-add under different casing
    /// clears every tombstone variant for the inbound.
    pub fn clear_removed_user(&self, inbound_tag: &str, email: &str) {
        self.inner
            .lock()
            .unwrap()
            .removed_users
            .retain(|(tag, removed), _| {
                !(tag == inbound_tag && removed.eq_ignore_ascii_case(email))
            });
    }
    /// Inbound removed/re-added: its removal tombstones no
    /// longer describe the (possibly new) handler's users.
    pub fn clear_removed_inbound(&self, inbound_tag: &str) {
        self.inner
            .lock()
            .unwrap()
            .removed_users
            .retain(|(tag, _), _| tag != inbound_tag);
    }
    pub fn close_all(&self) -> u64 {
        let ids: Vec<u64> = self.inner.lock().unwrap().live.keys().copied().collect();
        ids.iter().filter(|id| self.close(**id)).count() as u64
    }

    fn finish(&self, entry: &Entry) {
        if entry.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        entry.state.store(STATE_CLOSED, Ordering::SeqCst);
        entry
            .closed_unix_ms
            .store(unix_ms_now().max(1), Ordering::SeqCst);
        let uplink = entry.uplink.value().max(0) as u64;
        let downlink = entry.downlink.value().max(0) as u64;
        let mut inner = self.inner.lock().unwrap();
        let Some(live) = inner.live.remove(&entry.id) else {
            return;
        };
        inner.revision += 1;
        inner.completed_uplink += uplink;
        inner.completed_downlink += downlink;
        let tag = entry.outbound_tag.lock().unwrap().clone();
        let accounting = inner.accounting.entry(tag).or_default();
        if !entry.accounting_opened.swap(true, Ordering::SeqCst) {
            accounting.opened += 1;
        }
        accounting.completed += 1;
        if entry.host_closed.load(Ordering::SeqCst) {
            accounting.host_closed += 1;
        }
        accounting.uplink_bytes += uplink;
        accounting.downlink_bytes += downlink;
        inner.closed.push_back(live);
        while inner.closed.len() > CLOSED_HISTORY_LIMIT {
            inner.closed.pop_front();
        }
    }
}

/// Handle for one registered connection. Dropping it moves
/// the entry to the closed history.
pub struct ConnectionGuard {
    registry: Arc<ConnectionRegistry>,
    entry: Arc<Entry>,
}

impl ConnectionGuard {
    pub fn id(&self) -> u64 {
        self.entry.id
    }

    pub fn uplink_counter(&self) -> Arc<Counter> {
        self.entry.uplink.clone()
    }

    pub fn downlink_counter(&self) -> Arc<Counter> {
        self.entry.downlink.clone()
    }

    pub fn add_uplink(&self, bytes: u64) {
        self.entry.uplink.add(bytes as i64);
    }

    pub fn add_downlink(&self, bytes: u64) {
        self.entry.downlink.add(bytes as i64);
    }

    /// Sniffing may override the destination after the
    /// connection registered; keep the snapshot current.
    pub fn set_destination(&self, destination: &Destination) {
        let (address_type, address) = match &destination.address {
            Address::Domain(domain) => ("domain", domain.clone()),
            Address::Ipv4(ip) => ("ip", ip.to_string()),
            Address::Ipv6(ip) => ("ip", ip.to_string()),
        };
        *self.entry.destination.lock().unwrap() =
            (destination.network, address_type, address, destination.port);
    }
    pub fn set_outbound_tag(&self, tag: &str) {
        *self.entry.outbound_tag.lock().unwrap() = Some(tag.to_string());
        if !self.entry.accounting_opened.swap(true, Ordering::SeqCst) {
            let mut inner = self.registry.inner.lock().unwrap();
            inner
                .accounting
                .entry(Some(tag.to_string()))
                .or_default()
                .opened += 1;
        }
    }

    /// Outbound connected; relay is about to start.
    pub fn mark_active(&self) {
        if self
            .entry
            .state
            .compare_exchange(
                STATE_OPENING,
                STATE_ACTIVE,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        {
            self.entry
                .active_unix_ms
                .store(unix_ms_now().max(1), Ordering::SeqCst);
            self.registry.inner.lock().unwrap().revision += 1;
        }
    }

    pub fn cancel_token(&self) -> tokio_util::sync::CancellationToken {
        self.entry.cancel.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        self.entry.cancel.is_cancelled()
    }

    /// Packet path: how the host close reaches the connector.
    pub fn set_closer(&self, closer: Arc<dyn Fn() + Send + Sync>) {
        *self.entry.closer.lock().unwrap() = Some(closer.clone());
        if self.is_cancelled() {
            closer();
        }
    }

    pub fn finish(&self) {
        self.registry.finish(&self.entry);
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn destination() -> Destination {
        Destination::tcp(Address::Domain("example.com".into()), 443)
    }

    #[test]
    fn lifecycle_revision_history_and_totals() {
        let registry = ConnectionRegistry::new();
        let guard = registry.open("socks-in", &destination(), None);
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.connections.len(), 1);
        let info = &snapshot.connections[0];
        assert_eq!(info.state, "opening");
        assert_eq!(info.inbound_tag.as_deref(), Some("socks-in"));
        assert_eq!(info.outbound_tag, None);
        assert_eq!(info.address_type, "domain");
        assert_eq!(registry.active_count(), 1);

        guard.set_outbound_tag("direct");
        guard.mark_active();
        guard.add_uplink(100);
        guard.add_downlink(250);
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.revision, 2);
        assert_eq!(snapshot.connections[0].state, "active");
        assert_eq!(
            snapshot.connections[0].outbound_tag.as_deref(),
            Some("direct")
        );
        assert_eq!(registry.traffic_totals(), (100, 250));
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds.len(), 1);
        assert_eq!(accounting.outbounds[0].opened_connections, 1);
        assert_eq!(accounting.outbounds[0].active_uplink_bytes, 100);

        let id = guard.id();
        drop(guard);
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.revision, 3);
        assert!(snapshot.connections.is_empty());
        assert_eq!(snapshot.closed_connections.len(), 1);
        let closed = &snapshot.closed_connections[0];
        assert_eq!(closed.id, id);
        assert_eq!(closed.state, "closed");
        assert!(closed.closed_unix_ms.is_some());
        assert_eq!(closed.uplink_bytes, 100);
        assert_eq!(registry.active_count(), 0);
        // Totals keep completed bytes after the entry leaves live.
        assert_eq!(registry.traffic_totals(), (100, 250));
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds[0].completed_connections, 1);
        assert_eq!(accounting.outbounds[0].uplink_bytes, 100);
        assert_eq!(accounting.outbounds[0].active_uplink_bytes, 0);
        assert!(!registry.close(id));
    }

    #[test]
    fn close_cancels_and_counts_host_closed() {
        let registry = ConnectionRegistry::new();
        let guard = registry.open("", &destination(), None);
        guard.set_outbound_tag("direct");
        guard.mark_active();
        assert!(registry.close(guard.id()));
        assert!(guard.is_cancelled());
        drop(guard);
        let accounting = registry.accounting_snapshot();
        assert_eq!(accounting.outbounds[0].host_closed_connections, 1);
        // open + active + close-request + finish
        assert_eq!(registry.snapshot().revision, 4);
    }

    #[test]
    fn removed_user_connections_close_and_new_dispatches_start_cancelled() {
        let registry = ConnectionRegistry::new();
        let alice = registry.open("vless-in", &destination(), Some("alice@example.com"));
        let bob = registry.open("vless-in", &destination(), Some("bob@example.com"));
        let other_inbound = registry.open("trojan-in", &destination(), Some("alice@example.com"));
        assert_eq!(registry.close_by_user("vless-in", "alice@example.com"), 1);
        assert!(alice.is_cancelled());
        assert!(!bob.is_cancelled());
        assert!(!other_inbound.is_cancelled());
        // A carrier that outlived the removal (mux/SSH/QUIC)
        // cannot dispatch new children for the removed user.
        let late = registry.open("vless-in", &destination(), Some("alice@example.com"));
        assert!(late.is_cancelled());
        // Re-adding the user (any casing) lifts the tombstone.
        registry.clear_removed_user("vless-in", "Alice@Example.com");
        let readded = registry.open("vless-in", &destination(), Some("alice@example.com"));
        assert!(!readded.is_cancelled());
        // Removing the inbound clears its tombstones.
        registry.close_by_user("vless-in", "bob@example.com");
        registry.clear_removed_inbound("vless-in");
        let fresh = registry.open("vless-in", &destination(), Some("bob@example.com"));
        assert!(!fresh.is_cancelled());
    }

    #[test]
    fn closed_history_is_bounded_and_json_matches_schema() {
        let registry = ConnectionRegistry::new();
        for _ in 0..(CLOSED_HISTORY_LIMIT + 5) {
            drop(registry.open("tun-in", &destination(), None));
        }
        let snapshot = registry.snapshot();
        assert_eq!(snapshot.closed_connections.len(), CLOSED_HISTORY_LIMIT);
        assert_eq!(
            snapshot.closed_connections[0].id,
            (CLOSED_HISTORY_LIMIT + 5) as u64
        );
        let json: serde_json::Value = serde_json::from_str(&snapshot.to_json()).unwrap();
        assert_eq!(json["schemaVersion"], 1);
        assert_eq!(json["revision"], snapshot.revision);
        let entry = &json["closedConnections"][0];
        for field in [
            "id",
            "state",
            "inboundTag",
            "outboundTag",
            "network",
            "addressType",
            "address",
            "port",
            "startedUnixMs",
            "closedUnixMs",
            "uplinkBytes",
            "downlinkBytes",
        ] {
            assert!(entry.get(field).is_some(), "missing {field}");
        }
        assert_eq!(entry["network"], "tcp");
        assert!(entry["outboundTag"].is_null());
    }
}
