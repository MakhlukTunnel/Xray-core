pub mod browser_client;
pub mod client;
pub mod common;
pub mod config;
#[path = "config.pb.rs"]
pub mod config_pb;
pub mod connection;
pub mod dialer;
pub mod download;
pub mod h1_conn;
mod h2_conn;
pub(crate) mod h3_conn;
pub mod hub;
pub mod mux;
pub mod splithttp;
pub mod upload_queue;
mod upload_writer;
pub mod xpadding;

#[cfg(test)]
pub mod config_test;
#[cfg(test)]
pub mod mux_test;
#[cfg(test)]
pub mod splithttp_test;
#[cfg(test)]
pub mod upload_queue_test;

pub use browser_client::BrowserDialerClient;
pub use client::{DefaultDialerClient, DialerClient, SplitHttpClient};
pub use config::SplitHttpConfig;
pub use connection::{SplitConn, SplitHttpConnection};
pub use dialer::SplitHttpDialer;
pub use h1_conn::H1Conn;
pub use hub::{Requests, SplitHttpHub, SplitHttpServer};
pub use mux::SplitHttpMux;
pub use splithttp::PROTOCOL_NAME;
pub use upload_queue::UploadQueue;
pub use xpadding::XPadding;
#[cfg(test)]
mod scen_splithttp_test;

mod http;
mod request;
mod response_writer;
mod stream_up;

#[cfg(test)]
mod client_test;
#[cfg(test)]
mod interop_test;
#[cfg(test)]
mod pipeline_test;

#[cfg(test)]
mod h2_pool_test;

#[cfg(test)]
mod h2_wire_test;

#[cfg(test)]
mod download_test;

#[cfg(test)]
mod stream_up_test;

#[cfg(test)]
mod h3_test;

// A concurrent Command::spawn forks the process's entire descriptor table.
// CLOEXEC closes inherited port reservations only once that child executes.
// Run the core matrices in separate processes so another test's pre-exec child
// cannot retain their reservations during the close-and-bind handoff.
#[cfg(test)]
async fn isolated_core_matrix(name: &str) -> bool {
    const MARKER: &str = "XRAY_XHTTP_MATRIX_CHILD";
    if std::env::var(MARKER).as_deref() == Ok(name) {
        return false;
    }
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--ignored", "--nocapture"])
        .env(MARKER, name)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let status = tokio::time::timeout(std::time::Duration::from_secs(360), child.wait())
        .await
        .expect("isolated core matrix timed out")
        .unwrap();
    assert!(status.success(), "isolated core matrix {name}: {status}");
    true
}
