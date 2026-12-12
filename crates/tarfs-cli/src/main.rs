//! `tarfs`: Command-Line Interface for TarFS binary entrypoint.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

#[cfg(test)]
mod tests;

use anyhow::Result;
use clap::Parser;
use tarfs_cli::{run, Cli};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    run(cli).await
}
