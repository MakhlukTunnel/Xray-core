pub mod command;
#[path = "command.pb.rs"]
pub mod command_pb;

#[cfg(test)]
pub mod command_test;

#[path = "command_grpc.pb.rs"]
mod command_grpc_pb;

pub use command::StatsService;
