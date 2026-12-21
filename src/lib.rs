#![allow(clippy::module_inception)]
#![allow(clippy::type_complexity)]
// Client-only build cfg-gates server registration points; the
// now-unreferenced server helpers are dead code for the linker
// to strip, not warnings to chase per item.
#![cfg_attr(
    feature = "client-only",
    allow(dead_code, unused_imports, unused_variables)
)]

#[path = "../common/mod.rs"]
pub mod common;

#[path = "../transport/mod.rs"]
pub mod transport;

#[path = "../proxy/mod.rs"]
pub mod proxy;

#[path = "../features/mod.rs"]
pub mod features;

#[path = "../app/mod.rs"]
pub mod app;

#[path = "../infra/mod.rs"]
pub mod infra;

#[path = "../core/mod.rs"]
pub mod core;

#[cfg(test)]
#[path = "../testing/mod.rs"]
pub mod testing;

#[cfg(not(feature = "client-only"))]
#[path = "../main/mod.rs"]
pub mod main;
