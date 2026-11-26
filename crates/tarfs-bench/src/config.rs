//! Benchmark harness configuration, presets, and argument options.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Benchmark execution preset controlling corpus size, densities, and iterations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// Fast micro-suite for unit tests and rapid CI verification (< 5s).
    Fast,
    /// Standard developer benchmark suite (~30s).
    Standard,
    /// Full stress and density scalability evaluation.
    Stress,
}

/// Output format for benchmark reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// ANSI-formatted terminal tabular output.
    Text,
    /// Structured JSON output for CI and trend tracking.
    Json,
    /// GitHub-flavored markdown table.
    Markdown,
}

/// Comprehensive benchmark configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkConfig {
    /// Active preset tier.
    pub preset: Preset,
    /// Output format.
    pub output_format: OutputFormat,
    /// Target workload or suite name ("all", "open_stat", etc.).
    pub workload: String,
    /// File count tiers for archive density scaling tests.
    pub densities: Vec<usize>,
    /// Number of file lookups/stats sampled per density tier.
    pub sample_lookups: usize,
    /// Target file size in MiB for streaming read benchmarks.
    pub read_file_size_mib: usize,
    /// Number of random read iterations for 64K and 4K benchmarks.
    pub random_read_ops: usize,
    /// Number of small files for end-to-end composite scan benchmarks.
    pub scan_file_count: usize,
    /// Optional explicit temporary/benchmark directory.
    pub target_dir: Option<PathBuf>,
    /// Optional output file destination.
    pub output_file: Option<PathBuf>,
    /// Verbose progress logging.
    pub verbose: bool,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self::from_preset(Preset::Standard)
    }
}

impl BenchmarkConfig {
    /// Fast configuration for unit tests and smoke validation.
    pub fn fast() -> Self {
        Self::from_preset(Preset::Fast)
    }

    /// Standard configuration for developer benchmarks.
    pub fn standard() -> Self {
        Self::from_preset(Preset::Standard)
    }

    /// Stress configuration for deep scaling verification.
    pub fn stress() -> Self {
        Self::from_preset(Preset::Stress)
    }

    /// Construct a benchmark configuration from a preset.
    pub fn from_preset(preset: Preset) -> Self {
        match preset {
            Preset::Fast => Self {
                preset,
                output_format: OutputFormat::Text,
                workload: "open_stat".to_string(),
                densities: vec![50, 150, 300],
                sample_lookups: 100,
                read_file_size_mib: 2,
                random_read_ops: 50,
                scan_file_count: 100,
                target_dir: None,
                output_file: None,
                verbose: false,
            },
            Preset::Standard => Self {
                preset,
                output_format: OutputFormat::Text,
                workload: "open_stat".to_string(),
                densities: vec![100, 1_000, 5_000],
                sample_lookups: 500,
                read_file_size_mib: 32,
                random_read_ops: 500,
                scan_file_count: 2_500,
                target_dir: None,
                output_file: None,
                verbose: false,
            },
            Preset::Stress => Self {
                preset,
                output_format: OutputFormat::Text,
                workload: "open_stat".to_string(),
                densities: vec![100, 1_000, 10_000, 50_000, 100_000],
                sample_lookups: 1_000,
                read_file_size_mib: 100,
                random_read_ops: 2_000,
                scan_file_count: 10_000,
                target_dir: None,
                output_file: None,
                verbose: false,
            },
        }
    }
}
