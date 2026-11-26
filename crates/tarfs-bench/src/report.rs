//! Report formatting and benchmark execution runner.

use anyhow::{anyhow, Result};
use std::fs;

use crate::config::{BenchmarkConfig, OutputFormat};
use crate::workloads::concurrency::ConcurrencyWorkload;
use crate::workloads::endurance::EnduranceWorkload;
use crate::workloads::open_stat::OpenStatWorkload;
use crate::workloads::read_stream::ReadStreamWorkload;
use crate::workloads::scan_small_files::ScanSmallFilesWorkload;
use crate::workloads::snapshot::SnapshotWorkload;
use crate::workloads::traversal::TraversalWorkload;
use crate::workloads::write_cow::WriteCowWorkload;
use crate::workloads::{Workload, WorkloadReport};

/// Benchmark execution coordinator and report dispatcher.
pub struct BenchmarkReportRunner;

impl BenchmarkReportRunner {
    /// Execute configured benchmark workloads and output results.
    pub fn run_and_report(config: &BenchmarkConfig) -> Result<()> {
        let reports = Self::execute_workloads(config)?;

        let formatted = match config.output_format {
            OutputFormat::Text => {
                let mut s = String::new();
                for r in &reports {
                    s.push_str(&r.to_text());
                    s.push('\n');
                }
                s
            }
            OutputFormat::Markdown => {
                let mut s = String::new();
                s.push_str("# TarFS Performance Benchmark Report\n\n");
                for r in &reports {
                    s.push_str(&r.to_markdown());
                    s.push('\n');
                }
                s
            }
            OutputFormat::Json => {
                let array: Vec<serde_json::Value> = reports.iter().map(|r| r.to_json()).collect();
                serde_json::to_string_pretty(&array)?
            }
        };

        if let Some(dest) = &config.output_file {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(dest, &formatted)?;
            if config.verbose {
                println!("Saved benchmark report to {:?}", dest);
            }
        } else {
            print!("{formatted}");
        }

        Ok(())
    }

    /// Execute the workloads specified in `config`.
    pub fn execute_workloads(config: &BenchmarkConfig) -> Result<Vec<Box<dyn WorkloadReport>>> {
        let target = config.workload.to_lowercase();
        let mut reports = Vec::new();

        let mut executed = false;

        if target == "open_stat" || target == "open" || target == "all" {
            let workload = OpenStatWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if target == "read_stream" || target == "read" || target == "all" {
            let workload = ReadStreamWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if target == "concurrency_read" || target == "concurrency" || target == "all" {
            let workload = ConcurrencyWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if target == "scan_small_files" || target == "scan" || target == "all" {
            let workload = ScanSmallFilesWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if target == "write_cow" || target == "cow" || target == "write" || target == "all" {
            let workload = WriteCowWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if target == "traversal" || target == "readdir" || target == "scandir" || target == "all" {
            let workload = TraversalWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if target == "snapshot" || target == "snapshot_speed" || target == "all" {
            let workload = SnapshotWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if target == "endurance" || target == "endurance_stress" || target == "stress" || target == "all" {
            let workload = EnduranceWorkload;
            let report = workload.run(config)?;
            reports.push(report);
            executed = true;
        }

        if !executed {
            return Err(anyhow!("Unknown benchmark workload: '{}'", config.workload));
        }

        Ok(reports)
    }
}
