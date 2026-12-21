#[tokio::main]
async fn main() -> anyhow::Result<()> {
    xray_core::main::entry::run().await
}
