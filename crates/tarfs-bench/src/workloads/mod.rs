//! Benchmark workload definitions and registry.

use anyhow::Result;
use crate::config::BenchmarkConfig;

pub mod concurrency;
pub mod endurance;
pub mod open_stat;
pub mod read_stream;
pub mod scan_small_files;
pub mod snapshot;
pub mod traversal;
pub mod write_cow;

/// Common trait for all TarFS benchmark workloads.
pub trait Workload: Send + Sync {
    /// Workload identifier (e.g., "open_stat", "read_stream").
    fn name(&self) -> &'static str;

    /// Human-readable description of what this workload measures.
    fn description(&self) -> &'static str;

    /// Execute the workload against the provided benchmark configuration.
    fn run(&self, config: &BenchmarkConfig) -> Result<Box<dyn WorkloadReport>>;
}

/// Abstract report emitted by a benchmark workload.
pub trait WorkloadReport: Send + Sync {
    /// Name of the workload that produced this report.
    fn name(&self) -> &str;

    /// Render report as an ANSI-formatted text/table display.
    fn to_text(&self) -> String;

    /// Render report as a GitHub-flavored markdown table.
    fn to_markdown(&self) -> String;

    /// Export report as structured JSON value.
    fn to_json(&self) -> serde_json::Value;
}
