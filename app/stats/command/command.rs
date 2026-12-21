use super::command_grpc_pb::StatsRpcError;
use super::command_pb::*;
use crate::app::commander::Service;
use crate::features::stats::StatsManagerTrait;
use std::collections::HashMap;
use std::sync::Arc;

pub struct StatsService {
    stats_manager: Arc<dyn StatsManagerTrait>,
    start_time: std::time::Instant,
}

impl StatsService {
    pub fn new(stats_manager: Arc<dyn StatsManagerTrait>) -> Self {
        Self {
            stats_manager,
            start_time: std::time::Instant::now(),
        }
    }
    /// Port of Go GetSysStats: runtime memory/GC shape filled from
    /// process counters available to Rust (RSS/VmSize/threads on
    /// Linux); GC-only fields are zero because there is no GC.
    pub fn get_sys_stats(&self) -> SysStatsResponse {
        let mut alloc = 0u64;
        let mut sys = 0u64;
        let mut threads = 0u32;
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                let mut parts = line.split_whitespace();
                match (parts.next(), parts.next()) {
                    (Some("VmRSS:"), Some(value)) => {
                        alloc = value.parse::<u64>().unwrap_or(0) * 1024;
                    }
                    (Some("VmSize:"), Some(value)) => {
                        sys = value.parse::<u64>().unwrap_or(0) * 1024;
                    }
                    (Some("Threads:"), Some(value)) => {
                        threads = value.parse().unwrap_or(0);
                    }
                    _ => {}
                }
            }
        }
        SysStatsResponse {
            num_goroutine: threads,
            num_gc: 0,
            alloc,
            total_alloc: alloc,
            sys,
            mallocs: 0,
            frees: 0,
            live_objects: 0,
            pause_total_ns: 0,
            uptime: self.start_time.elapsed().as_secs() as u32,
        }
    }
    pub fn get_stat(&self, name: &str, reset: bool) -> i64 {
        self.get_stats(GetStatsRequest {
            name: name.into(),
            reset,
        })
        .ok()
        .and_then(|r| r.stat)
        .map_or(0, |s| s.value)
    }
    pub fn query_stats(&self, pattern: &str, reset: bool) -> HashMap<String, i64> {
        self.query_stats_request(QueryStatsRequest {
            pattern: pattern.into(),
            reset,
        })
        .stat
        .into_iter()
        .map(|s| (s.name, s.value))
        .collect()
    }
    pub(super) fn get_stats(
        &self,
        request: GetStatsRequest,
    ) -> Result<GetStatsResponse, StatsRpcError> {
        let counter = self
            .stats_manager
            .get_counter(&request.name)
            .ok_or_else(|| StatsRpcError::missing(&request.name))?;
        let value = if request.reset {
            counter.set(0)
        } else {
            counter.value()
        };
        Ok(GetStatsResponse {
            stat: Some(Stat {
                name: request.name,
                value,
            }),
        })
    }
    pub(super) fn get_stats_online(
        &self,
        request: GetStatsRequest,
    ) -> Result<GetStatsResponse, StatsRpcError> {
        let map = self
            .stats_manager
            .get_online_map(&request.name)
            .ok_or_else(|| StatsRpcError::missing(&request.name))?;
        Ok(GetStatsResponse {
            stat: Some(Stat {
                name: request.name,
                value: map.count() as i64,
            }),
        })
    }
    pub(super) fn get_stats_online_ip_list(
        &self,
        request: GetStatsRequest,
    ) -> Result<GetStatsOnlineIpListResponse, StatsRpcError> {
        let map = self
            .stats_manager
            .get_online_map(&request.name)
            .ok_or_else(|| StatsRpcError::missing(&request.name))?;
        Ok(GetStatsOnlineIpListResponse {
            name: request.name,
            ips: map.ip_time_map(),
        })
    }
    pub(super) fn query_stats_request(&self, request: QueryStatsRequest) -> QueryStatsResponse {
        let mut stat = Vec::new();
        self.stats_manager.visit_counters(&mut |name, counter| {
            if name.contains(&request.pattern) {
                let value = if request.reset {
                    counter.set(0)
                } else {
                    counter.value()
                };
                stat.push(Stat {
                    name: name.to_owned(),
                    value,
                });
            }
            true
        });
        QueryStatsResponse { stat }
    }
    pub(super) fn get_all_online_users(
        &self,
        _: GetAllOnlineUsersRequest,
    ) -> GetAllOnlineUsersResponse {
        GetAllOnlineUsersResponse {
            users: self.stats_manager.get_all_online_users(),
        }
    }
    pub(super) fn get_users_stats(&self, request: GetUsersStatsRequest) -> GetUsersStatsResponse {
        let mut users: HashMap<String, UserStat> = HashMap::new();
        self.stats_manager.visit_online_maps(&mut |name, map| {
            if map.count() == 0 {
                return true;
            }
            let rest = name.split_once(">>>").map_or("", |(_, rest)| rest);
            let email = rest.split_once(">>>").map_or(rest, |(email, _)| email);
            let mut ips = Vec::new();
            map.for_each(&mut |ip, last_seen| {
                ips.push(OnlineIpEntry {
                    ip: ip.to_owned(),
                    last_seen,
                });
                true
            });
            if !ips.is_empty() {
                users.insert(
                    email.to_owned(),
                    UserStat {
                        email: email.to_owned(),
                        ips,
                        traffic: request.include_traffic.then(TrafficUserStat::default),
                    },
                );
            }
            true
        });
        if request.include_traffic {
            self.stats_manager.visit_counters(&mut |name, counter| {
                let (suffix, uplink) = if name.ends_with(">>>traffic>>>uplink") {
                    (">>>traffic>>>uplink", true)
                } else if name.ends_with(">>>traffic>>>downlink") {
                    (">>>traffic>>>downlink", false)
                } else {
                    return true;
                };
                // Primary slices off seven bytes without checking a user prefix.
                let Some(email) = name.get("user>>>".len()..name.len() - suffix.len()) else {
                    return true;
                };
                if let Some(user) = users.get_mut(email) {
                    let value = if request.reset {
                        counter.set(0)
                    } else {
                        counter.value()
                    };
                    let traffic = user.traffic.as_mut().unwrap();
                    if uplink {
                        traffic.uplink = value;
                    } else {
                        traffic.downlink = value;
                    }
                }
                true
            });
        }
        GetUsersStatsResponse {
            users: users.into_values().collect(),
        }
    }
}

impl Service for StatsService {
    fn service_name(&self) -> &str {
        "xray.app.stats.command.StatsService"
    }
}

// Compatibility facade for existing Rust callers.
pub struct StatsCommandServer(StatsService);
impl StatsCommandServer {
    pub fn new(manager: Arc<crate::app::stats::StatsManager>) -> Self {
        Self(StatsService::new(manager))
    }
    pub fn get_stat_value(&self, name: &str) -> i64 {
        self.0.get_stat(name, false)
    }
    pub fn query_stats(&self, pattern: &str) -> HashMap<String, i64> {
        self.0.query_stats(pattern, false)
    }
}
