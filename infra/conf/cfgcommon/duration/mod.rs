pub mod duration;

#[cfg(test)]
pub mod duration_test;

pub use duration::{parse_duration, parse_duration_ns};
