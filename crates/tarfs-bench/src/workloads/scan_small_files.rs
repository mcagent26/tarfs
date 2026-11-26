//! Small-file end-to-end composite scan benchmark (`scan_small_files`).
//!
//! Measures end-to-end composite lifecycle (`open() + stat() + read() + close()`)
//! across thousands of small files (< 4 KiB) where path resolution, file opening,
//! and SQLite index lookup dominate I/O transfer time.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Instant;
use tarfs_vfs::VaultManager;

use crate::config::BenchmarkConfig;
use crate::harness::{LatencyHistogram, MachineInfo};
use crate::workloads::{Workload, WorkloadReport};

/// End-to-end scan performance results for a single filesystem target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanTargetResult {
    /// Target filesystem name.
    pub target_name: String,
    /// Total small files scanned.
    pub total_files: usize,
    /// Total wall-clock duration in milliseconds.
    pub total_duration_ms: f64,
    /// Aggregate throughput in files/sec.
    pub files_per_sec: f64,
    /// Average latency per file in microseconds.
    pub avg_latency_us: f64,
    /// Median latency (p50) in microseconds.
    pub p50_latency_us: f64,
    /// 99th percentile latency (p99) in microseconds.
    pub p99_latency_us: f64,
}

/// Full aggregated report for the `scan_small_files` workload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSmallFilesReport {
    pub machine: MachineInfo,
    pub targets: Vec<ScanTargetResult>,
}

impl WorkloadReport for ScanSmallFilesReport {
    fn name(&self) -> &str {
        "scan_small_files"
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("\n====================================================================================================\n");
        out.push_str(" TARFS BENCHMARK: SMALL-FILE COMPOSITE SCAN (OPEN + STAT + READ + CLOSE)\n");
        out.push_str("====================================================================================================\n");
        out.push_str(&format!(
            "Machine: OS={}, Arch={}, CPUs={}\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "{:<24} | {:<12} | {:<16} | {:<16} | {:<16}\n",
            "Workload Target", "Total Files", "Total Duration", "Files / Sec", "p50 / p99 Latency"
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");

        for t in &self.targets {
            let lat_str = format!("{:.1} µs / {:.1} µs", t.p50_latency_us, t.p99_latency_us);
            out.push_str(&format!(
                "{:<24} | {:>10}   | {:>13.1} ms | {:>14.0} /s | {:>16}\n",
                t.target_name,
                t.total_files,
                t.total_duration_ms,
                t.files_per_sec,
                lat_str
            ));
        }
        out.push_str("====================================================================================================\n");
        out
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Small-File End-to-End Scan (Includes Open + Stat + Read + Close)\n");
        out.push_str(&format!(
            "- **Machine**: {} ({}), {} CPUs\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("- **Workload Target**: Composite metadata + I/O lifecycle across small files (< 4 KiB)\n\n");
        out.push_str("| Workload Target | Total Files | Total Duration | Files / Sec | Avg Latency per File | p50 Latency | p99 Latency |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");

        for t in &self.targets {
            out.push_str(&format!(
                "| **{}** | {} files | {:.1} ms | {:.0} files/s | {:.1} µs | {:.1} µs | {:.1} µs |\n",
                t.target_name,
                t.total_files,
                t.total_duration_ms,
                t.files_per_sec,
                t.avg_latency_us,
                t.p50_latency_us,
                t.p99_latency_us
            ));
        }
        out.push_str("\n");
        out
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Workload implementation for `scan_small_files`.
pub struct ScanSmallFilesWorkload;

impl Workload for ScanSmallFilesWorkload {
    fn name(&self) -> &'static str {
        "scan_small_files"
    }

    fn description(&self) -> &'static str {
        "Measures end-to-end composite open + stat + read + close across thousands of small files (< 4 KiB)"
    }

    fn run(&self, config: &BenchmarkConfig) -> Result<Box<dyn WorkloadReport>> {
        let machine = MachineInfo::default();
        let file_count = config.scan_file_count.max(20);

        let (_tmp_guard, base_tmp) = match &config.target_dir {
            Some(dir) => (None, dir.clone()),
            None => {
                let td = tempfile::tempdir()?;
                let p = td.path().to_path_buf();
                (Some(td), p)
            }
        };

        let native_dir = base_tmp.join("native");
        let vault_dir = base_tmp.join("vault");
        let cache_dir = base_tmp.join("cache");

        fs::create_dir_all(&native_dir)?;

        // 1. Generate small files (< 4 KiB, 64 B to 3.5 KiB)
        let mut rel_paths = Vec::with_capacity(file_count);
        let mut native_paths = Vec::with_capacity(file_count);

        for i in 0..file_count {
            let seed = (i as u64)
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);

            // Size: 64 bytes to 3500 bytes (< 4 KiB)
            let size = 64 + ((seed % (3500 - 64)) as usize);
            let dir_id = (seed >> 8) % 50;
            let rel = format!("small_dir_{dir_id:02}/file_{i:05}.cfg");
            let full = native_dir.join(&rel);

            if let Some(p) = full.parent() {
                fs::create_dir_all(p)?;
            }

            let pattern = (seed as u8).wrapping_mul(37);
            let payload = vec![pattern; size];
            fs::write(&full, &payload)?;

            rel_paths.push(rel);
            native_paths.push(full);
        }

        // 2. Initialize TarFS vault and ingest files into immutable lower layer
        let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "bench_passphrase", None)
            .with_context(|| "Failed initializing vault for scan_small_files")?;
        let view = mgr.open_view("main")
            .with_context(|| "Failed opening view for scan_small_files")?;

        let ingest_items: Vec<(&str, &Path)> = rel_paths
            .iter()
            .zip(&native_paths)
            .map(|(rel, p)| (rel.as_str(), p.as_path()))
            .collect();

        view.ingest_files_from_disk(&ingest_items)?;
        view.snapshot("commit small files lower tar layer", false)?;

        // 3. Stage small files into Upper CoW layer
        let mut cow_rel_paths = Vec::with_capacity(file_count);
        for i in 0..file_count {
            let cow_rel = format!("cow_small/file_{i:05}.cfg");
            view.write_full_file(&cow_rel, b"cow small file payload")?;
            cow_rel_paths.push(cow_rel);
        }

        // Warm-up pass: ensure equal operating system and layer cache warm states
        {
            for p in &native_paths {
                if let Ok(mut f) = fs::File::open(p) {
                    let mut b = [0u8; 128];
                    let _ = f.read(&mut b);
                }
            }
            for rel in &cow_rel_paths {
                if let Ok(h) = view.open_file_with_flags(rel, libc::O_RDONLY) {
                    let mut b = [0u8; 128];
                    let _ = h.read(&view, 0, &mut b);
                }
            }
            for rel in &rel_paths {
                if let Ok(h) = view.open_file_with_flags(rel, libc::O_RDONLY) {
                    let mut b = [0u8; 128];
                    let _ = h.read(&view, 0, &mut b);
                }
            }
        }

        let mut targets = Vec::new();

        // Target 1: Native APFS Host Filesystem
        {
            let mut latencies = Vec::with_capacity(file_count);
            let start = Instant::now();

            for p in &native_paths {
                let t0 = Instant::now();
                let mut f = fs::File::open(p)?;
                let meta = f.metadata()?;
                let mut buf = vec![0u8; meta.len() as usize];
                f.read_exact(&mut buf)?;
                drop(f);
                latencies.push(t0.elapsed().as_nanos() as u64);
            }

            let total_dur = start.elapsed();
            let hist = LatencyHistogram::from_samples(latencies);
            targets.push(ScanTargetResult {
                target_name: "Native Host FS".to_string(),
                total_files: file_count,
                total_duration_ms: total_dur.as_secs_f64() * 1000.0,
                files_per_sec: hist.ops_per_sec(total_dur),
                avg_latency_us: hist.mean_us(),
                p50_latency_us: hist.p50_us(),
                p99_latency_us: hist.p99_us(),
            });
        }

        // Target 2: TarFS Upper CoW Layer
        {
            let mut latencies = Vec::with_capacity(file_count);
            let start = Instant::now();

            for rel in &cow_rel_paths {
                let t0 = Instant::now();
                let handle = view.open_file_with_flags(rel, libc::O_RDONLY)?;
                let attr = view.getattr(rel)?;
                let mut buf = vec![0u8; attr.size as usize];
                handle.read(&view, 0, &mut buf)?;
                drop(handle);
                latencies.push(t0.elapsed().as_nanos() as u64);
            }

            let total_dur = start.elapsed();
            let hist = LatencyHistogram::from_samples(latencies);
            targets.push(ScanTargetResult {
                target_name: "TarFS Upper CoW".to_string(),
                total_files: file_count,
                total_duration_ms: total_dur.as_secs_f64() * 1000.0,
                files_per_sec: hist.ops_per_sec(total_dur),
                avg_latency_us: hist.mean_us(),
                p50_latency_us: hist.p50_us(),
                p99_latency_us: hist.p99_us(),
            });
        }

        // Target 3: TarFS Tar Archive (SQLite Composite Index + AEAD Chunk Decrypt)
        {
            let mut latencies = Vec::with_capacity(file_count);
            let start = Instant::now();

            for rel in &rel_paths {
                let t0 = Instant::now();
                let handle = view.open_file_with_flags(rel, libc::O_RDONLY)?;
                let attr = view.getattr(rel)?;
                let mut buf = vec![0u8; attr.size as usize];
                handle.read(&view, 0, &mut buf)?;
                drop(handle);
                latencies.push(t0.elapsed().as_nanos() as u64);
            }

            let total_dur = start.elapsed();
            let hist = LatencyHistogram::from_samples(latencies);
            targets.push(ScanTargetResult {
                target_name: "TarFS Tar Archive".to_string(),
                total_files: file_count,
                total_duration_ms: total_dur.as_secs_f64() * 1000.0,
                files_per_sec: hist.ops_per_sec(total_dur),
                avg_latency_us: hist.mean_us(),
                p50_latency_us: hist.p50_us(),
                p99_latency_us: hist.p99_us(),
            });
        }

        if config.target_dir.is_none() {
            let _ = fs::remove_dir_all(&base_tmp);
        }

        Ok(Box::new(ScanSmallFilesReport { machine, targets }))
    }
}
