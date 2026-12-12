//! TarFS Performance Benchmark CLI Entry Point (`tarfs-bench`).
#![cfg_attr(test, allow(clippy::disallowed_methods))]

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use tarfs_bench::{
    BenchmarkConfig, BenchmarkReportRunner, OutputFormat, Preset,
};

#[derive(Parser, Debug)]
#[command(
    name = "tarfs-bench",
    about = "TarFS End-to-End Performance Benchmarking and Stress Testing Suite",
    version
)]
struct CliArgs {
    /// Workload preset (fast for quick CI checks, standard for dev, stress for full scaling).
    #[arg(short, long, value_enum, default_value_t = Preset::Standard)]
    preset: Preset,

    /// Workload or benchmark suite to run (e.g. 'open_stat', 'all').
    #[arg(short, long, default_value = "open_stat")]
    workload: String,

    /// Output report format (text, json, markdown).
    #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Text)]
    output_format: OutputFormat,

    /// Optional file destination to write the benchmark report.
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,

    /// Override archive file count densities (e.g. --densities 100,1000,5000).
    #[arg(long, value_delimiter = ',')]
    densities: Option<Vec<usize>>,

    /// Override number of lookups/stats sampled per density tier.
    #[arg(long)]
    sample_lookups: Option<usize>,

    /// Enable verbose progress logging.
    #[arg(short, long)]
    verbose: bool,
}

fn main() -> Result<()> {
    let args = CliArgs::parse();

    let mut config = BenchmarkConfig::from_preset(args.preset);
    config.workload = args.workload;
    config.output_format = args.output_format;
    config.output_file = args.output;
    config.verbose = args.verbose;

    if let Some(d) = args.densities {
        if !d.is_empty() {
            config.densities = d;
        }
    }
    if let Some(s) = args.sample_lookups {
        config.sample_lookups = s;
    }

    BenchmarkReportRunner::run_and_report(&config)?;

    Ok(())
}
