use anyhow::Result;
use clap::Parser;
use discord_proxy::cli::Cli;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .init();

    discord_proxy::run(Cli::parse()).await
}
