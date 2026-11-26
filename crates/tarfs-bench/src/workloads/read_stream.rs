//! Pure I/O read throughput and latency benchmark on pre-opened handles (`read_stream`).
//!
//! Measures raw byte transfer bandwidth (MB/s) and random read latency/IOPS across:
//! 1. Native host filesystem (baseline disk speed).
//! 2. TarFS CoW Upper layer (`views/<view>/upper/`).
//! 3. TarFS Tar archive layer (seeking to `blobs/<file_id>.enc` + 64 KiB XChaCha20-Poly1305 decryption).
//!
//! Strictly adheres to the current measurement isolation rule: all file handles and leases
//! are pre-opened prior to starting the I/O timer, isolating data transfer from open/index overhead.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::time::Instant;
use tarfs_vfs::VaultManager;

use crate::config::BenchmarkConfig;
use crate::harness::{LatencyHistogram, MachineInfo};
use crate::workloads::{Workload, WorkloadReport};

const CHUNK_256K: usize = 256 * 1024;
const CHUNK_64K: usize = 64 * 1024;
const CHUNK_4K: usize = 4 * 1024;

/// Measurement results for a single read target path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathReadResult {
    /// Human-readable target name.
    pub target_name: String,
    /// Sequential read throughput in MB/s (64 KiB chunks).
    pub seq_mb_s: f64,
    /// Per-chunk latency distribution for sequential read.
    pub seq_latency: LatencyHistogram,
    /// Sequential multi-chunk read throughput in MB/s (256 KiB chunks, 4-way parallel decryption).
    pub seq_256k_mb_s: f64,
    /// Per-read latency distribution for sequential 256 KiB read.
    pub seq_256k_latency: LatencyHistogram,
    /// Random 64 KiB read throughput in MB/s.
    pub rand_64k_mb_s: f64,
    /// Per-chunk latency distribution for random 64 KiB read.
    pub rand_64k_latency: LatencyHistogram,
    /// Random 4 KiB read throughput in IOPS (transactions/sec).
    pub rand_4k_iops: f64,
    /// Latency distribution for random 4 KiB read.
    pub rand_4k_latency: LatencyHistogram,
}

/// Full aggregated report for the `read_stream` workload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadStreamReport {
    pub machine: MachineInfo,
    pub file_size_bytes: u64,
    pub native: PathReadResult,
    pub cow: PathReadResult,
    pub tar: PathReadResult,
}

impl WorkloadReport for ReadStreamReport {
    fn name(&self) -> &str {
        "read_stream"
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("\n====================================================================================================\n");
        out.push_str(" TARFS BENCHMARK: PURE I/O READ THROUGHPUT (PRE-OPENED HANDLES)\n");
        out.push_str("====================================================================================================\n");
        out.push_str(&format!(
            "Machine: OS={}, Arch={}, CPUs={} | Test File Size: {:.2} MiB\n",
            self.machine.os,
            self.machine.arch,
            self.machine.cpu_count,
            (self.file_size_bytes as f64) / (1024.0 * 1024.0)
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "{:<26} | {:<16} | {:<18} | {:<16} | {:<14}\n",
            "Read Path", "Seq 64K MB/s", "Seq 256K (4-Way)", "Random 64K MB/s", "Random 4K IOPS"
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");

        for target in &[&self.native, &self.cow, &self.tar] {
            out.push_str(&format!(
                "{:<26} | {:>13.1} MB/s | {:>15.1} MB/s | {:>13.1} MB/s | {:>14.0}\n",
                target.target_name,
                target.seq_mb_s,
                target.seq_256k_mb_s,
                target.rand_64k_mb_s,
                target.rand_4k_iops
            ));
        }
        out.push_str("====================================================================================================\n");
        out
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Pure I/O Read Throughput (Pre-Opened Handles — Excludes File Open Latency)\n");
        out.push_str(&format!(
            "- **Machine**: {} ({}), {} CPUs\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str(&format!(
            "- **Dataset**: {:.2} MiB test file, pre-opened file descriptors\n\n",
            (self.file_size_bytes as f64) / (1024.0 * 1024.0)
        ));
        out.push_str("| Read Path | Seq 64K (MB/s) | Seq 256K 4-Way (MB/s) | Random 64K (MB/s) | Random 4K (IOPS) |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");

        for target in &[&self.native, &self.cow, &self.tar] {
            out.push_str(&format!(
                "| **{}** | {:.1} MB/s | {:.1} MB/s | {:.1} MB/s | {:.0} |\n",
                target.target_name,
                target.seq_mb_s,
                target.seq_256k_mb_s,
                target.rand_64k_mb_s,
                target.rand_4k_iops
            ));
        }
        out.push_str("\n");
        out
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Workload implementation for `read_stream`.
pub struct ReadStreamWorkload;

impl Workload for ReadStreamWorkload {
    fn name(&self) -> &'static str {
        "read_stream"
    }

    fn description(&self) -> &'static str {
        "Measures pure I/O read throughput (sequential MB/s, random 64K MB/s, random 4K IOPS) on pre-opened handles"
    }

    fn run(&self, config: &BenchmarkConfig) -> Result<Box<dyn WorkloadReport>> {
        let machine = MachineInfo::default();
        let file_size_bytes = (config.read_file_size_mib as u64) * 1024 * 1024;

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

        // 1. Generate test file payload with deterministic repeatable pattern
        let test_file_rel = "stream_benchmark/large_stream.dat";
        let native_file_path = native_dir.join(test_file_rel);
        if let Some(parent) = native_file_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut pattern_buf = vec![0u8; CHUNK_64K];
        for (i, b) in pattern_buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(17);
        }

        {
            let mut f = fs::File::create(&native_file_path)?;
            let mut remaining = file_size_bytes;
            while remaining > 0 {
                let write_len = remaining.min(pattern_buf.len() as u64) as usize;
                f.write_all(&pattern_buf[..write_len])?;
                remaining -= write_len as u64;
            }
            f.flush()?;
        }

        // 2. Initialize TarFS vault and ingest files
        let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "bench_passphrase", None)
            .with_context(|| "Failed initializing vault for read_stream")?;
        let view = mgr.open_view("main")
            .with_context(|| "Failed opening view for read_stream")?;

        // Ingest into Lower Tar Layer and snapshot
        let items: [(&str, &std::path::Path); 1] = [(test_file_rel, &native_file_path)];
        view.ingest_files_from_disk(&items)?;
        view.snapshot("commit lower tar layer for read stream", false)?;

        // Create Upper CoW file with identical size
        let cow_file_rel = "cow_stream/large_stream.dat";
        {
            let mut remaining = file_size_bytes;
            let mut offset = 0u64;
            while remaining > 0 {
                let write_len = remaining.min(pattern_buf.len() as u64) as usize;
                view.write(cow_file_rel, offset, &pattern_buf[..write_len])?;
                offset += write_len as u64;
                remaining -= write_len as u64;
            }
        }

        // 3. Pre-open file handles (STRICT ISOLATION REQUIREMENT: zero open overhead in timing loops)
        let native_file = fs::File::open(&native_file_path)?;
        let cow_handle = view.open_file_with_flags(cow_file_rel, libc::O_RDONLY)?;
        let tar_handle = view.open_file_with_flags(test_file_rel, libc::O_RDONLY)?;

        // Pre-warm pass: guarantee equal operating system and disk cache warm states across all three targets
        {
            let mut warmup_buf = vec![0u8; CHUNK_64K];
            let mut off = 0u64;
            while off < file_size_bytes {
                let read_len = (file_size_bytes - off).min(CHUNK_64K as u64) as usize;
                let _ = native_file.read_at(&mut warmup_buf[..read_len], off);
                let _ = cow_handle.read(&view, off, &mut warmup_buf[..read_len]);
                let _ = tar_handle.read(&view, off, &mut warmup_buf[..read_len]);
                off += read_len as u64;
            }
        }

        // Pre-compute aligned random offsets
        let random_ops = config.random_read_ops.max(10);
        let chunk_count_64k = (file_size_bytes / (CHUNK_64K as u64)).max(1);
        let chunk_count_4k = (file_size_bytes / (CHUNK_4K as u64)).max(1);

        let rand_64k_offsets: Vec<u64> = (0..random_ops)
            .map(|i| {
                let seed = (i as u64).wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (seed % chunk_count_64k) * (CHUNK_64K as u64)
            })
            .collect();

        let rand_4k_offsets: Vec<u64> = (0..random_ops)
            .map(|i| {
                let seed = (i as u64).wrapping_mul(1442695040888963407).wrapping_add(6364136223846793005);
                (seed % chunk_count_4k) * (CHUNK_4K as u64)
            })
            .collect();

        // 4. Benchmark Native Storage
        let native_res = benchmark_read_target(
            "Native Host FS",
            file_size_bytes,
            &rand_64k_offsets,
            &rand_4k_offsets,
            |offset, buf| {
                native_file.read_at(buf, offset).map_err(|e| anyhow::anyhow!(e))
            },
        )?;

        // 5. Benchmark TarFS CoW Upper Layer
        let cow_res = benchmark_read_target(
            "TarFS Upper CoW",
            file_size_bytes,
            &rand_64k_offsets,
            &rand_4k_offsets,
            |offset, buf| cow_handle.read(&view, offset, buf),
        )?;

        // 6. Benchmark TarFS Lower Tar Layer (AEAD Decrypted)
        let tar_res = benchmark_read_target(
            "TarFS Tar Archive (AEAD)",
            file_size_bytes,
            &rand_64k_offsets,
            &rand_4k_offsets,
            |offset, buf| tar_handle.read(&view, offset, buf),
        )?;

        // Cleanup temporary benchmark files
        if config.target_dir.is_none() {
            let _ = fs::remove_dir_all(&base_tmp);
        }

        Ok(Box::new(ReadStreamReport {
            machine,
            file_size_bytes,
            native: native_res,
            cow: cow_res,
            tar: tar_res,
        }))
    }
}

/// Helper function to execute sequential, random 64K, and random 4K benchmarks for a target reader closure.
fn benchmark_read_target<F>(
    name: &str,
    file_size_bytes: u64,
    rand_64k_offsets: &[u64],
    rand_4k_offsets: &[u64],
    mut read_fn: F,
) -> Result<PathReadResult>
where
    F: FnMut(u64, &mut [u8]) -> Result<usize>,
{
    // A. Sequential Streaming Read
    let mut seq_buf = vec![0u8; CHUNK_64K];
    let mut seq_latencies = Vec::new();
    let mut offset = 0u64;
    let seq_start = Instant::now();

    while offset < file_size_bytes {
        let read_len = (file_size_bytes - offset).min(CHUNK_64K as u64) as usize;
        let t0 = Instant::now();
        let n = read_fn(offset, &mut seq_buf[..read_len])?;
        seq_latencies.push(t0.elapsed().as_nanos() as u64);
        if n == 0 {
            break;
        }
        offset += n as u64;
    }
    let seq_elapsed = seq_start.elapsed();
    let seq_mb_s = if seq_elapsed.as_secs_f64() > 0.0 {
        (offset as f64) / (1024.0 * 1024.0 * seq_elapsed.as_secs_f64())
    } else {
        0.0
    };
    let seq_latency = LatencyHistogram::from_samples(seq_latencies);

    // B. Sequential 256 KiB Multi-Chunk Reads (exercises 4-way parallel decryption in IndexedTarReader)
    let mut seq_256k_buf = vec![0u8; CHUNK_256K];
    let mut seq_256k_latencies = Vec::new();
    let mut offset_256k = 0u64;
    let seq_256k_start = Instant::now();

    while offset_256k < file_size_bytes {
        let read_len = (file_size_bytes - offset_256k).min(CHUNK_256K as u64) as usize;
        let t0 = Instant::now();
        let n = read_fn(offset_256k, &mut seq_256k_buf[..read_len])?;
        seq_256k_latencies.push(t0.elapsed().as_nanos() as u64);
        if n == 0 {
            break;
        }
        offset_256k += n as u64;
    }
    let seq_256k_elapsed = seq_256k_start.elapsed();
    let seq_256k_mb_s = if seq_256k_elapsed.as_secs_f64() > 0.0 {
        (offset_256k as f64) / (1024.0 * 1024.0 * seq_256k_elapsed.as_secs_f64())
    } else {
        0.0
    };
    let seq_256k_latency = LatencyHistogram::from_samples(seq_256k_latencies);

    // C. Random 64 KiB Reads
    let mut rand_64k_buf = vec![0u8; CHUNK_64K];
    let mut rand_64k_latencies = Vec::with_capacity(rand_64k_offsets.len());
    let mut rand_64k_bytes = 0u64;
    let rand_64k_start = Instant::now();

    for &off in rand_64k_offsets {
        let t0 = Instant::now();
        let n = read_fn(off, &mut rand_64k_buf)?;
        rand_64k_latencies.push(t0.elapsed().as_nanos() as u64);
        rand_64k_bytes += n as u64;
    }
    let rand_64k_elapsed = rand_64k_start.elapsed();
    let rand_64k_mb_s = if rand_64k_elapsed.as_secs_f64() > 0.0 {
        (rand_64k_bytes as f64) / (1024.0 * 1024.0 * rand_64k_elapsed.as_secs_f64())
    } else {
        0.0
    };
    let rand_64k_latency = LatencyHistogram::from_samples(rand_64k_latencies);

    // C. Random 4 KiB Reads (IOPS)
    let mut rand_4k_buf = vec![0u8; CHUNK_4K];
    let mut rand_4k_latencies = Vec::with_capacity(rand_4k_offsets.len());
    let rand_4k_start = Instant::now();

    for &off in rand_4k_offsets {
        let t0 = Instant::now();
        let _n = read_fn(off, &mut rand_4k_buf)?;
        rand_4k_latencies.push(t0.elapsed().as_nanos() as u64);
    }
    let rand_4k_elapsed = rand_4k_start.elapsed();
    let rand_4k_iops = if rand_4k_elapsed.as_secs_f64() > 0.0 {
        (rand_4k_offsets.len() as f64) / rand_4k_elapsed.as_secs_f64()
    } else {
        0.0
    };
    let rand_4k_latency = LatencyHistogram::from_samples(rand_4k_latencies);

    Ok(PathReadResult {
        target_name: name.to_string(),
        seq_mb_s,
        seq_latency,
        seq_256k_mb_s,
        seq_256k_latency,
        rand_64k_mb_s,
        rand_64k_latency,
        rand_4k_iops,
        rand_4k_latency,
    })
}
