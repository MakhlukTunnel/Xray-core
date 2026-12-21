pub mod command;
#[path = "command.pb.rs"]
pub mod command_pb;
pub mod config;

#[cfg(test)]
pub mod command_test;

pub use command::RoutingService;
pub use config::CommandRoutingContext;
