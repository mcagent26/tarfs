//! TarFS Performance Benchmarking, Optimization & Stress Testing Harness (`tarfs-bench`).
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod config;
pub mod corpus;
pub mod harness;
pub mod report;
pub mod workloads;

pub use config::{BenchmarkConfig, OutputFormat, Preset};
pub use corpus::{generate_deterministic_corpus, CorpusItem, CorpusStats};
pub use harness::{LatencyHistogram, MachineInfo, RssSampler, Timer};
pub use report::BenchmarkReportRunner;
pub use workloads::Workload;

#[cfg(test)]
mod tests;
