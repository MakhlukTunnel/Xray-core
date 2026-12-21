// Mirrors udp.go: prefix header masks (Serialize/Match with state)
// and the standalone handshake packet conns.
use super::config::{UDPConfig, UDPItem, UDPStandaloneConfig};
use super::evaluator::{
    EvalContext, collect_saved_udp_sizes, evaluate_expr, evaluate_udp_items,
    evaluate_udp_items_with_context, measure_item, measure_udp_items,
    measure_udp_items_with_fallback, size_map_from_eval_context,
};
use super::state::{StateStore, Vars, clone_vars};
use crate::common::errors::{Error, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const UDP_CUSTOM_MAGIC: &[u8] = b"CUSTOM-UDP";
pub const UDP_STANDALONE_BUFFER_SIZE: usize = 4096;

fn udp_state_key(addr: Option<SocketAddr>) -> String {
    addr.map(|addr| addr.to_string()).unwrap_or_default()
}

/// Go matchUDPItems: match header items against data, capturing saves.
pub fn match_udp_items(
    items: &[UDPItem],
    data: &[u8],
    total_size: usize,
    initial: Option<&Vars>,
) -> Option<Vars> {
    if data.len() < total_size {
        return None;
    }
    let mut ctx = EvalContext::new();
    if let Some(initial) = initial {
        ctx.vars = clone_vars(initial);
    }
    let mut offset = 0usize;
    for item in items {
        let length = measure_item(
            item.rand,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            &mut size_map_from_eval_context(&ctx),
        )
        .ok()?;
        if data.len() - offset < length {
            return None;
        }
        let segment = &data[offset..offset + length];
        let matched = if item.rand > 0 {
            true
        } else if !item.packet.is_empty() {
            item.packet == segment
        } else if !item.var.is_empty() {
            ctx.vars
                .get(&item.var)
                .is_some_and(|saved| saved == segment)
        } else if let Some(expr) = &item.expr {
            evaluate_expr(expr, &ctx)
                .and_then(|value| value.as_bytes())
                .is_ok_and(|expected| expected == segment)
        } else {
            true
        };
        if !matched {
            return None;
        }
        if !item.save.is_empty() {
            ctx.vars.insert(item.save.clone(), segment.to_vec());
        }
        offset += length;
    }
    Some(ctx.vars)
}

#[derive(Clone)]
pub struct UdpCustomClient {
    client: Vec<UDPItem>,
    server: Vec<UDPItem>,
    merged: Vec<u8>,
    read: usize,
    state: Arc<StateStore>,
    vars: Arc<Mutex<Vars>>,
}

impl UdpCustomClient {
    pub fn try_new(config: &UDPConfig) -> Result<Self> {
        let client_saved_sizes = collect_saved_udp_sizes(&config.client);
        let size = measure_udp_items(&config.client)?;
        let read = measure_udp_items_with_fallback(&config.server, Some(&client_saved_sizes))?;
        Ok(Self {
            client: config.client.clone(),
            server: config.server.clone(),
            merged: vec![0u8; size],
            read,
            state: Arc::new(StateStore::new(Duration::from_secs(5))),
            vars: Arc::new(Mutex::new(Vars::new())),
        })
    }

    pub fn new(config: &UDPConfig) -> Self {
        Self::try_new(config).unwrap_or_else(|_| Self {
            client: config.client.clone(),
            server: config.server.clone(),
            merged: Vec::new(),
            read: 0,
            state: Arc::new(StateStore::new(Duration::from_secs(5))),
            vars: Arc::new(Mutex::new(Vars::new())),
        })
    }

    pub fn size(&self) -> usize {
        self.merged.len()
    }

    pub fn read_size(&self) -> usize {
        self.read
    }

    /// Go Serialize: evaluate without context, fall back to merged.
    pub fn serialize(&self, buf: &mut [u8]) {
        match evaluate_udp_items(&self.client) {
            Ok(evaluated) if evaluated.len() == self.merged.len() => {
                buf[..evaluated.len()].copy_from_slice(&evaluated);
            }
            _ => {
                let n = buf.len().min(self.merged.len());
                buf[..n].copy_from_slice(&self.merged[..n]);
            }
        }
    }

    /// Go Match: capture server header vars into state.
    pub fn match_packet(&self, packet: &[u8], addr: Option<SocketAddr>) -> bool {
        let initial = self.state.get(&udp_state_key(addr));
        match match_udp_items(&self.server, packet, self.read, initial.as_ref()) {
            Some(vars) => {
                self.state.set(&udp_state_key(addr), &vars);
                *self.vars.lock().unwrap() = vars;
                true
            }
            None => false,
        }
    }

    pub fn matches(&self, packet: &[u8]) -> bool {
        self.match_packet(packet, None)
    }

    pub fn vars(&self) -> Vars {
        clone_vars(&self.vars.lock().unwrap())
    }

    /// Go WriteTo header evaluation with endpoint metadata + state.
    /// Err mirrors Go's drop-packet path (caller drops, returns 0).
    pub fn wrap_payload_to(
        &self,
        payload: &[u8],
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> Result<Vec<u8>> {
        let mut ctx = EvalContext::with_addrs(local, remote);
        if let Some(vars) = self.state.get(&udp_state_key(remote)) {
            ctx.vars = clone_vars(&vars);
        } else {
            let vars = self.vars.lock().unwrap();
            if !vars.is_empty() {
                ctx.vars = clone_vars(&vars);
            }
        }
        let evaluated = evaluate_udp_items_with_context(&self.client, &mut ctx)?;
        if evaluated.len() != self.merged.len() {
            return Err(Error::Message("header size mismatch".into()));
        }
        self.state.set(&udp_state_key(remote), &ctx.vars);
        let mut out = evaluated;
        out.extend_from_slice(payload);
        Ok(out)
    }

    pub fn wrap_payload(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; self.size() + payload.len()];
        self.serialize(&mut out[..self.size()]);
        out[self.size()..].copy_from_slice(payload);
        out
    }

    pub fn unwrap_payload_from<'a>(
        &self,
        packet: &'a [u8],
        addr: Option<SocketAddr>,
    ) -> Result<&'a [u8]> {
        if !self.match_packet(packet, addr) {
            return Err(Error::Protocol("UDP custom header mismatch".into()));
        }
        if packet.len() < self.read {
            return Err(Error::Protocol("UDP packet too short".into()));
        }
        Ok(&packet[self.read..])
    }

    pub fn unwrap_payload<'a>(&self, packet: &'a [u8]) -> Result<&'a [u8]> {
        self.unwrap_payload_from(packet, None)
    }
}

#[derive(Clone)]
pub struct UdpCustomServer {
    client: Vec<UDPItem>,
    server: Vec<UDPItem>,
    merged: Vec<u8>,
    read: usize,
    state: Arc<StateStore>,
    vars: Arc<Mutex<Vars>>,
}

impl UdpCustomServer {
    pub fn try_new(config: &UDPConfig) -> Result<Self> {
        let client_saved_sizes = collect_saved_udp_sizes(&config.client);
        let size = measure_udp_items_with_fallback(&config.server, Some(&client_saved_sizes))?;
        let read = measure_udp_items(&config.client)?;
        Ok(Self {
            client: config.client.clone(),
            server: config.server.clone(),
            merged: vec![0u8; size],
            read,
            state: Arc::new(StateStore::new(Duration::from_secs(5))),
            vars: Arc::new(Mutex::new(Vars::new())),
        })
    }

    pub fn new(config: &UDPConfig) -> Self {
        Self::try_new(config).unwrap_or_else(|_| Self {
            client: config.client.clone(),
            server: config.server.clone(),
            merged: Vec::new(),
            read: 0,
            state: Arc::new(StateStore::new(Duration::from_secs(5))),
            vars: Arc::new(Mutex::new(Vars::new())),
        })
    }

    pub fn size(&self) -> usize {
        self.merged.len()
    }

    pub fn read_size(&self) -> usize {
        self.read
    }

    pub fn serialize(&self, buf: &mut [u8]) {
        match evaluate_udp_items(&self.server) {
            Ok(evaluated) if evaluated.len() == self.merged.len() => {
                buf[..evaluated.len()].copy_from_slice(&evaluated);
            }
            _ => {
                let n = buf.len().min(self.merged.len());
                buf[..n].copy_from_slice(&self.merged[..n]);
            }
        }
    }

    pub fn match_packet(&self, packet: &[u8], addr: Option<SocketAddr>) -> bool {
        let initial = self.state.get(&udp_state_key(addr));
        match match_udp_items(&self.client, packet, self.read, initial.as_ref()) {
            Some(vars) => {
                self.state.set(&udp_state_key(addr), &vars);
                *self.vars.lock().unwrap() = vars;
                true
            }
            None => false,
        }
    }

    pub fn matches(&self, packet: &[u8]) -> bool {
        self.match_packet(packet, None)
    }

    pub fn vars(&self) -> Vars {
        clone_vars(&self.vars.lock().unwrap())
    }

    pub fn wrap_payload_to(
        &self,
        payload: &[u8],
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> Result<Vec<u8>> {
        let mut ctx = EvalContext::with_addrs(local, remote);
        if let Some(vars) = self.state.get(&udp_state_key(remote)) {
            ctx.vars = clone_vars(&vars);
        } else {
            let vars = self.vars.lock().unwrap();
            if !vars.is_empty() {
                ctx.vars = clone_vars(&vars);
            }
        }
        let evaluated = evaluate_udp_items_with_context(&self.server, &mut ctx)?;
        if evaluated.len() != self.merged.len() {
            return Err(Error::Message("header size mismatch".into()));
        }
        self.state.set(&udp_state_key(remote), &ctx.vars);
        let mut out = evaluated;
        out.extend_from_slice(payload);
        Ok(out)
    }

    pub fn wrap_payload(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; self.size() + payload.len()];
        self.serialize(&mut out[..self.size()]);
        out[self.size()..].copy_from_slice(payload);
        out
    }

    pub fn unwrap_payload_from<'a>(
        &self,
        packet: &'a [u8],
        addr: Option<SocketAddr>,
    ) -> Result<&'a [u8]> {
        if !self.match_packet(packet, addr) {
            return Err(Error::Protocol("UDP custom header mismatch".into()));
        }
        if packet.len() < self.read {
            return Err(Error::Protocol("UDP packet too short".into()));
        }
        Ok(&packet[self.read..])
    }

    pub fn unwrap_payload<'a>(&self, packet: &'a [u8]) -> Result<&'a [u8]> {
        self.unwrap_payload_from(packet, None)
    }
}

/// Go udpCustomStandaloneClientConn state machine (packet level):
/// first write to an addr sends the client header alone and waits
/// for the exact-size server header reply before payload flows.
pub struct UdpCustomStandaloneClient {
    client: Vec<UDPItem>,
    server: Vec<UDPItem>,
    state: StateStore,
    read: usize,
    wait: Mutex<HashMap<String, Vars>>,
}

impl UdpCustomStandaloneClient {
    pub fn try_new(config: &UDPStandaloneConfig) -> Result<Self> {
        let client_saved_sizes = collect_saved_udp_sizes(&config.client);
        let read = measure_udp_items_with_fallback(&config.server, Some(&client_saved_sizes))?;
        Ok(Self {
            client: config.client.clone(),
            server: config.server.clone(),
            state: StateStore::new(Duration::from_secs(5)),
            read,
            wait: Mutex::new(HashMap::new()),
        })
    }

    pub fn read_size(&self) -> usize {
        self.read
    }

    pub fn established(&self, addr: Option<SocketAddr>) -> bool {
        self.state.get(&udp_state_key(addr)).is_some()
    }

    /// Build + register the handshake request for addr (Go WriteTo
    /// before state exists). Caller sends it, then feeds replies to
    /// try_complete_handshake until it returns true.
    pub fn handshake_request(
        &self,
        local: Option<SocketAddr>,
        addr: Option<SocketAddr>,
    ) -> Result<Vec<u8>> {
        let mut ctx = EvalContext::with_addrs(local, addr);
        let request = evaluate_udp_items_with_context(&self.client, &mut ctx)?;
        self.wait
            .lock()
            .unwrap()
            .insert(udp_state_key(addr), clone_vars(&ctx.vars));
        Ok(request)
    }

    pub fn cancel_handshake(&self, addr: Option<SocketAddr>) {
        self.wait.lock().unwrap().remove(&udp_state_key(addr));
    }

    /// Go tryCompleteHandshake: exact-size matching reply completes.
    pub fn try_complete_handshake(&self, addr: Option<SocketAddr>, data: &[u8]) -> bool {
        let key = udp_state_key(addr);
        let waiter_vars = {
            let wait = self.wait.lock().unwrap();
            match wait.get(&key) {
                Some(vars) => clone_vars(vars),
                None => return false,
            }
        };
        if data.len() != self.read {
            return false;
        }
        match match_udp_items(&self.server, data, self.read, Some(&waiter_vars)) {
            Some(vars) => {
                self.state.set(&key, &vars);
                self.wait.lock().unwrap().remove(&key);
                true
            }
            None => false,
        }
    }
}

/// Go udpCustomStandaloneServerConn state machine: exact-size
/// client header packets get a server header reply and are
/// consumed; everything else passes through untouched.
pub struct UdpCustomStandaloneServer {
    client: Vec<UDPItem>,
    server: Vec<UDPItem>,
    state: StateStore,
    read: usize,
}

impl UdpCustomStandaloneServer {
    pub fn try_new(config: &UDPStandaloneConfig) -> Result<Self> {
        let read = measure_udp_items(&config.client)?;
        Ok(Self {
            client: config.client.clone(),
            server: config.server.clone(),
            state: StateStore::new(Duration::from_secs(5)),
            read,
        })
    }

    pub fn read_size(&self) -> usize {
        self.read
    }

    /// Returns Some(response) when data was a handshake packet
    /// (consumed, reply to send), None for payload passthrough.
    pub fn handle_packet(
        &self,
        local: Option<SocketAddr>,
        addr: Option<SocketAddr>,
        data: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if data.len() == self.read {
            if let Some(vars) = match_udp_items(&self.client, data, self.read, None) {
                let mut ctx = EvalContext::with_addrs(local, addr);
                ctx.vars = clone_vars(&vars);
                let response = evaluate_udp_items_with_context(&self.server, &mut ctx)?;
                self.state.set(&udp_state_key(addr), &ctx.vars);
                return Ok(Some(response));
            }
        }
        Ok(None)
    }
}
