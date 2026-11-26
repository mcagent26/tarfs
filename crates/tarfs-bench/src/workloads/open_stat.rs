//! Archive density scalability benchmark (`open_stat`).
//!
//! Characterizes how file open and stat operations scale as archive density ($N$)
//! increases from small to massive archive sizes, demonstrating $O(\log N)$ or $O(1)$
//! SQLite composite index scaling versus traditional raw tar $O(N)$ linear scans.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tarfs_vfs::VaultManager;

use crate::config::{BenchmarkConfig, Preset};
use crate::corpus::generate_deterministic_corpus;
use crate::harness::{LatencyHistogram, MachineInfo};
use crate::workloads::{Workload, WorkloadReport};

/// Density scaling measurement result for a single archive size tier ($N$).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DensityTierResult {
    /// Number of files indexed in the archive layer.
    pub density: usize,
    /// Sampled lookups count.
    pub sample_count: usize,
    /// TarFS Lower Tar layer (SQLite indexed) open latency histogram.
    pub tar_open: LatencyHistogram,
    /// TarFS Lower Tar layer stat latency histogram.
    pub tar_stat: LatencyHistogram,
    /// TarFS Upper CoW layer open latency histogram.
    pub cow_open: LatencyHistogram,
    /// TarFS Upper CoW layer stat latency histogram.
    pub cow_stat: LatencyHistogram,
    /// Native host filesystem open latency histogram.
    pub native_open: LatencyHistogram,
    /// Native host filesystem stat latency histogram.
    pub native_stat: LatencyHistogram,
    /// TarFS Lower Tar p50 open relative to Native p50 open (`TarFS / Native`).
    pub open_scaling_ratio: f64,
    /// TarFS Lower Tar p50 stat relative to Native p50 stat (`TarFS / Native`).
    pub stat_scaling_ratio: f64,
}

/// Full aggregated report for the `open_stat` workload across all densities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenStatReport {
    pub machine: MachineInfo,
    pub tiers: Vec<DensityTierResult>,
}

impl WorkloadReport for OpenStatReport {
    fn name(&self) -> &str {
        "open_stat_scale"
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("\n========================================================================================\n");
        out.push_str(" TARFS BENCHMARK: ARCHIVE DENSITY OPEN & STAT SCALABILITY\n");
        out.push_str("========================================================================================\n");
        out.push_str(&format!(
            "Machine: OS={}, Arch={}, CPUs={}\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("----------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "{:<10} | {:<18} | {:<18} | {:<18} | {:<12}\n",
            "Archive N", "TarFS Open (p50/p99)", "TarFS Stat (p50/p99)", "Native Open (p50/p99)", "Scale Ratio"
        ));
        out.push_str("----------------------------------------------------------------------------------------\n");

        for t in &self.tiers {
            let tar_open_str = format!("{:.1} µs / {:.1} µs", t.tar_open.p50_us(), t.tar_open.p99_us());
            let tar_stat_str = format!("{:.1} µs / {:.1} µs", t.tar_stat.p50_us(), t.tar_stat.p99_us());
            let nat_open_str = format!("{:.1} µs / {:.1} µs", t.native_open.p50_us(), t.native_open.p99_us());
            let ratio_str = format!("{:.2}x", t.open_scaling_ratio);

            out.push_str(&format!(
                "{:<10} | {:<18} | {:<18} | {:<18} | {:<12}\n",
                format!("N = {}", t.density),
                tar_open_str,
                tar_stat_str,
                nat_open_str,
                ratio_str
            ));
        }
        out.push_str("----------------------------------------------------------------------------------------\n");
        out.push_str("Upper CoW Layer Comparison:\n");
        for t in &self.tiers {
            out.push_str(&format!(
                "  N = {:<6} => CoW Open: p50={:.1} µs, p99={:.1} µs | CoW Stat: p50={:.1} µs, p99={:.1} µs\n",
                t.density,
                t.cow_open.p50_us(),
                t.cow_open.p99_us(),
                t.cow_stat.p50_us(),
                t.cow_stat.p99_us()
            ));
        }
        out.push_str("========================================================================================\n");
        out
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Archive Density Open/Stat Scaling\n");
        out.push_str(&format!(
            "- **Machine**: {} ({}), {} CPUs\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("- **Target Subsystems**: SQLite B-Tree Composite Index vs. Upper CoW vs. Native Host FS\n\n");
        out.push_str("| Archive File Count (N) | TarFS Open (p50) | TarFS Open (p99) | TarFS Stat (p50) | Native Open (p50) | Scaling Ratio |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");

        for t in &self.tiers {
            out.push_str(&format!(
                "| **N = {}** | {:.1} µs | {:.1} µs | {:.1} µs | {:.1} µs | {:.2}x |\n",
                t.density,
                t.tar_open.p50_us(),
                t.tar_open.p99_us(),
                t.tar_stat.p50_us(),
                t.native_open.p50_us(),
                t.open_scaling_ratio
            ));
        }
        out.push_str("\n");
        out
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Workload implementation for `open_stat`.
pub struct OpenStatWorkload;

impl Workload for OpenStatWorkload {
    fn name(&self) -> &'static str {
        "open_stat"
    }

    fn description(&self) -> &'static str {
        "Measures file open and stat latency across archive densities (N=100 to N=100,000)"
    }

    fn run(&self, config: &BenchmarkConfig) -> Result<Box<dyn WorkloadReport>> {
        let machine = MachineInfo::default();
        let mut tiers = Vec::new();

        let (_tmp_guard, base_tmp) = match &config.target_dir {
            Some(dir) => (None, dir.clone()),
            None => {
                let td = tempfile::tempdir()?;
                let p = td.path().to_path_buf();
                (Some(td), p)
            }
        };

        let compact_sizes = config.preset == Preset::Fast;

        for &density in &config.densities {
            let tier_dir = base_tmp.join(format!("density_{density}"));
            fs::create_dir_all(&tier_dir)?;

            let native_dir = tier_dir.join("native");
            let vault_dir = tier_dir.join("vault");
            let cache_dir = tier_dir.join("cache");

            fs::create_dir_all(&native_dir)?;

            // 1. Generate deterministic corpus
            let (corpus_items, _stats) =
                generate_deterministic_corpus(density, &native_dir, compact_sizes)
                    .with_context(|| format!("Failed generating corpus for N={density}"))?;

            // 2. Initialize TarFS vault and ingest files into immutable lower layer
            let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "bench_passphrase", None)
                .with_context(|| format!("Failed initializing vault for N={density}"))?;
            let view = mgr.open_view("main")
                .with_context(|| format!("Failed opening view for N={density}"))?;

            let native_paths: Vec<PathBuf> = corpus_items
                .iter()
                .map(|item| native_dir.join(&item.rel_path))
                .collect();

            let ingest_items: Vec<(&str, &Path)> = corpus_items
                .iter()
                .zip(&native_paths)
                .map(|(item, p)| (item.rel_path.as_str(), p.as_path()))
                .collect();

            view.ingest_files_from_disk(&ingest_items)?;
            view.snapshot("archive density layer commit", false)?;

            // 3. Stage Upper CoW test files
            let cow_file_count = 20.min(density);
            let mut cow_paths = Vec::with_capacity(cow_file_count);
            for k in 0..cow_file_count {
                let cow_rel = format!("cow_dir/staged_file_{k:03}.dat");
                view.write_full_file(&cow_rel, b"cow staging payload for benchmark")?;
                cow_paths.push(cow_rel);
            }

            // 4. Sample files to benchmark
            let sample_count = config.sample_lookups.min(density).max(1);
            let step = (density as f64) / (sample_count as f64);
            let sampled_indices: Vec<usize> = (0..sample_count)
                .map(|i| ((i as f64 * step) as usize).min(density - 1))
                .collect();

            // 5. Benchmark Native Open & Stat
            let mut native_open_samples = Vec::with_capacity(sample_count);
            let mut native_stat_samples = Vec::with_capacity(sample_count);

            for &idx in &sampled_indices {
                let p = &native_paths[idx];

                // Native Stat
                let t_stat = Instant::now();
                let _meta = fs::metadata(p)?;
                native_stat_samples.push(t_stat.elapsed().as_nanos() as u64);

                // Native Open
                let t_open = Instant::now();
                let _f = fs::File::open(p)?;
                native_open_samples.push(t_open.elapsed().as_nanos() as u64);
            }

            // 6. Benchmark TarFS Lower Tar Open & Stat (via SQLite composite index)
            let mut tar_open_samples = Vec::with_capacity(sample_count);
            let mut tar_stat_samples = Vec::with_capacity(sample_count);

            for &idx in &sampled_indices {
                let rel = &corpus_items[idx].rel_path;

                // Lower Tar Stat
                let t_stat = Instant::now();
                let _attr = view.getattr(rel)?;
                tar_stat_samples.push(t_stat.elapsed().as_nanos() as u64);

                // Lower Tar Open
                let t_open = Instant::now();
                let _handle = view.open_file_with_flags(rel, libc::O_RDONLY)?;
                tar_open_samples.push(t_open.elapsed().as_nanos() as u64);
            }

            // 7. Benchmark TarFS Upper CoW Open & Stat
            let mut cow_open_samples = Vec::with_capacity(sample_count);
            let mut cow_stat_samples = Vec::with_capacity(sample_count);

            for i in 0..sample_count {
                let cow_rel = &cow_paths[i % cow_paths.len()];

                // Upper CoW Stat
                let t_stat = Instant::now();
                let _attr = view.getattr(cow_rel)?;
                cow_stat_samples.push(t_stat.elapsed().as_nanos() as u64);

                // Upper CoW Open
                let t_open = Instant::now();
                let _handle = view.open_file_with_flags(cow_rel, libc::O_RDONLY)?;
                cow_open_samples.push(t_open.elapsed().as_nanos() as u64);
            }

            // Clean up temporary tier directory to bound disk usage
            let _ = fs::remove_dir_all(&tier_dir);

            // Compute histograms
            let tar_open = LatencyHistogram::from_samples(tar_open_samples);
            let tar_stat = LatencyHistogram::from_samples(tar_stat_samples);
            let cow_open = LatencyHistogram::from_samples(cow_open_samples);
            let cow_stat = LatencyHistogram::from_samples(cow_stat_samples);
            let native_open = LatencyHistogram::from_samples(native_open_samples);
            let native_stat = LatencyHistogram::from_samples(native_stat_samples);

            let open_scaling_ratio = if native_open.p50_ns > 0 {
                (tar_open.p50_ns as f64) / (native_open.p50_ns as f64)
            } else {
                1.0
            };

            let stat_scaling_ratio = if native_stat.p50_ns > 0 {
                (tar_stat.p50_ns as f64) / (native_stat.p50_ns as f64)
            } else {
                1.0
            };

            tiers.push(DensityTierResult {
                density,
                sample_count,
                tar_open,
                tar_stat,
                cow_open,
                cow_stat,
                native_open,
                native_stat,
                open_scaling_ratio,
                stat_scaling_ratio,
            });
        }

        // Clean up base temporary dir if we created it
        if config.target_dir.is_none() {
            let _ = fs::remove_dir_all(&base_tmp);
        }

        Ok(Box::new(OpenStatReport { machine, tiers }))
    }
}
