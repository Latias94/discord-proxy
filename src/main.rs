use anyhow::Result;
use clap::Parser;

mod app;
mod bridge;
mod cli;
mod config;
mod discord;
mod hook;
mod launch;
mod proxy;

use cli::Cli;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_level(true)
        .init();

    app::run(Cli::parse()).await
}
