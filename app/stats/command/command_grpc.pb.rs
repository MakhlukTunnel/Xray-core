//! Unary bindings for the h2 commander. Message types come from command.proto.
use super::StatsService;
use super::command_pb::*;
use prost::Message;

#[derive(Debug)]
pub(crate) struct StatsRpcError {
    pub code: u8,
    pub message: String,
}
impl StatsRpcError {
    pub(super) fn missing(name: &str) -> Self {
        Self {
            code: 5,
            message: format!("{name} not found."),
        }
    }
}
fn decode<M: Message + Default>(body: &[u8]) -> Result<M, StatsRpcError> {
    M::decode(body).map_err(|error| StatsRpcError {
        code: 13,
        message: format!("invalid protobuf: {error}"),
    })
}
impl StatsService {
    pub(crate) fn call_rpc(&self, method: &str, body: &[u8]) -> Result<Vec<u8>, StatsRpcError> {
        Ok(match method {
            "GetStats" => self.get_stats(decode(body)?)?.encode_to_vec(),
            "GetStatsOnline" => self.get_stats_online(decode(body)?)?.encode_to_vec(),
            "GetStatsOnlineIpList" => self
                .get_stats_online_ip_list(decode(body)?)?
                .encode_to_vec(),
            "QueryStats" => self.query_stats_request(decode(body)?).encode_to_vec(),
            "GetAllOnlineUsers" => self.get_all_online_users(decode(body)?).encode_to_vec(),
            "GetUsersStats" => self.get_users_stats(decode(body)?).encode_to_vec(),
            "GetSysStats" => {
                let _: SysStatsRequest = decode(body)?;
                self.get_sys_stats().encode_to_vec()
            }
            _ => {
                return Err(StatsRpcError {
                    code: 12,
                    message: format!(
                        "unknown method {method} for service xray.app.stats.command.StatsService"
                    ),
                });
            }
        })
    }
}
