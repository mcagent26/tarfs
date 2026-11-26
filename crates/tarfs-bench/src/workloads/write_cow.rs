//! Copy-on-Write (CoW) copy-up cost and upper-layer write throughput benchmark (`write_cow`).
//!
//! Measures:
//! 1. First-write copy-up latency across file size tiers (1 KiB, 64 KiB, 1 MiB, 10 MiB, 32 MiB)
//!    from lower immutable layer into upper writable layer.
//! 2. Subsequent write latency to already copied-up files (verifying zero copy-up overhead).
//! 3. Upper layer sequential and random write throughput vs native host filesystem.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;
use tarfs_vfs::VaultManager;

use crate::config::{BenchmarkConfig, Preset};
use crate::harness::{LatencyHistogram, MachineInfo};
use crate::workloads::{Workload, WorkloadReport};

/// Copy-up latency performance for a single file size tier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyUpTierResult {
    pub file_size_bytes: usize,
    pub file_size_label: String,
    pub initial_copy_up_us: f64,
    pub subsequent_write_us: f64,
    pub speedup_factor: f64,
}

/// Pure write throughput result for a target filesystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteStreamResult {
    pub target_name: String,
    pub seq_write_mb_s: f64,
    pub random_write_iops: u64,
    pub random_write_p50_us: f64,
}

/// Aggregated report for the `write_cow` workload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteCowReport {
    pub machine: MachineInfo,
    pub tiers: Vec<CopyUpTierResult>,
    pub streaming: Vec<WriteStreamResult>,
}

impl WorkloadReport for WriteCowReport {
    fn name(&self) -> &str {
        "write_cow"
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("\n====================================================================================================\n");
        out.push_str(" TARFS BENCHMARK: COPY-ON-WRITE (COPY-UP) LATENCY & UPPER WRITE THROUGHPUT\n");
        out.push_str("====================================================================================================\n");
        out.push_str(&format!(
            "Machine: OS={}, Arch={}, CPUs={}\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str("PART 1: FIRST-WRITE COPY-UP LATENCY (LOWER TAR -> UPPER COW)\n");
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "{:<16} | {:<20} | {:<22} | {:<12}\n",
            "File Size Tier", "First Write (Copy-Up)", "Subsequent Write", "Subsequent Speedup"
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        for t in &self.tiers {
            out.push_str(&format!(
                "{:<16} | {:>14.1} µs    | {:>16.2} µs      | {:>10.1}x\n",
                t.file_size_label, t.initial_copy_up_us, t.subsequent_write_us, t.speedup_factor
            ));
        }

        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str("PART 2: UPPER LAYER WRITE THROUGHPUT VS NATIVE HOST FILESYSTEM\n");
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "{:<24} | {:<20} | {:<20} | {:<16}\n",
            "Target Filesystem", "Seq 64K Write MB/s", "Random 4K IOPS", "Random p50 Latency"
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        for s in &self.streaming {
            out.push_str(&format!(
                "{:<24} | {:>15.1} MB/s | {:>15} IOPS  | {:>11.1} µs\n",
                s.target_name, s.seq_write_mb_s, s.random_write_iops, s.random_write_p50_us
            ));
        }
        out.push_str("====================================================================================================\n");
        out
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Copy-on-Write (Copy-Up) Latency & Upper Write Throughput\n\n");
        out.push_str(&format!(
            "**Environment**: OS `{}`, Arch `{}`, {} Logical Cores\n\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("#### Part 1: First-Write Copy-Up Latency\n\n");
        out.push_str("| File Size Tier | Initial First Write (Copy-Up) | Subsequent Write | Subsequent Speedup |\n");
        out.push_str("| :--- | :---: | :---: | :---: |\n");
        for t in &self.tiers {
            out.push_str(&format!(
                "| **{}** | {:.1} µs | {:.2} µs | {:.1}x |\n",
                t.file_size_label, t.initial_copy_up_us, t.subsequent_write_us, t.speedup_factor
            ));
        }
        out.push_str("\n#### Part 2: Upper Layer Write Throughput\n\n");
        out.push_str("| Target Filesystem | Seq 64K Write MB/s | Random 4K IOPS | Random p50 Latency |\n");
        out.push_str("| :--- | :---: | :---: | :---: |\n");
        for s in &self.streaming {
            out.push_str(&format!(
                "| **{}** | {:.1} MB/s | {} IOPS | {:.1} µs |\n",
                s.target_name, s.seq_write_mb_s, s.random_write_iops, s.random_write_p50_us
            ));
        }
        out.push('\n');
        out
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Workload implementation for `write_cow`.
pub struct WriteCowWorkload;

impl Workload for WriteCowWorkload {
    fn name(&self) -> &'static str {
        "write_cow"
    }

    fn description(&self) -> &'static str {
        "Copy-on-Write (CoW) copy-up latency by file size and upper write throughput"
    }

    fn run(&self, config: &BenchmarkConfig) -> Result<Box<dyn WorkloadReport>> {
        let scratch_dir = tempfile::tempdir().context("Failed creating tempdir for write_cow")?;
        let vault_dir = scratch_dir.path().join("vault");
        let cache_dir = scratch_dir.path().join("cache");
        let native_dir = scratch_dir.path().join("native");
        fs::create_dir_all(&native_dir)?;

        let (tiers, stream_file_size, random_iterations) = match config.preset {
            Preset::Fast => (
                vec![
                    (1024, "1 KiB".to_string()),
                    (64 * 1024, "64 KiB".to_string()),
                    (1024 * 1024, "1 MiB".to_string()),
                    (4 * 1024 * 1024, "4 MiB".to_string()),
                ],
                4 * 1024 * 1024,
                200,
            ),
            Preset::Standard => (
                vec![
                    (1024, "1 KiB".to_string()),
                    (64 * 1024, "64 KiB".to_string()),
                    (1024 * 1024, "1 MiB".to_string()),
                    (10 * 1024 * 1024, "10 MiB".to_string()),
                    (32 * 1024 * 1024, "32 MiB".to_string()),
                ],
                32 * 1024 * 1024,
                1000,
            ),
            Preset::Stress => (
                vec![
                    (1024, "1 KiB".to_string()),
                    (64 * 1024, "64 KiB".to_string()),
                    (1024 * 1024, "1 MiB".to_string()),
                    (10 * 1024 * 1024, "10 MiB".to_string()),
                    (64 * 1024 * 1024, "64 MiB".to_string()),
                ],
                64 * 1024 * 1024,
                2000,
            ),
        };

        // 1. Generate lower layer tier files and ingest them
        let mut tier_files = Vec::new();
        for (idx, (size, label)) in tiers.iter().enumerate() {
            let rel = format!("cow_test/tier_file_{idx}_{label}.dat");
            let full = native_dir.join(&rel);
            if let Some(p) = full.parent() {
                fs::create_dir_all(p)?;
            }
            let payload = vec![(idx as u8).wrapping_mul(41); *size];
            fs::write(&full, &payload)?;
            tier_files.push((rel, full, *size, label.clone()));
        }

        let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "bench_passphrase", None)
            .context("Failed initializing vault for write_cow")?;
        let view = mgr.open_view("main").context("Failed opening view for write_cow")?;

        let ingest_refs: Vec<(&str, &Path)> = tier_files
            .iter()
            .map(|(rel, p, _, _)| (rel.as_str(), p.as_path()))
            .collect();

        view.ingest_files_from_disk(&ingest_refs)?;
        view.snapshot("commit lower files for cow benchmark", false)?;

        // 2. Measure first-write copy-up latency vs subsequent write latency
        let mut tier_results = Vec::new();
        let write_payload = b"MODIFIED_PAYLOAD_CHUNK_DATA_HERE";

        for (rel, _, size, label) in &tier_files {
            // First write: triggers lower read + AEAD decryption + upper staging + WAL dirty commit
            let t0 = Instant::now();
            let mut handle = view.open_file_with_flags(rel, libc::O_RDWR)?;
            handle.write(&view, 0, write_payload)?;
            let copy_up_dur = t0.elapsed();
            let initial_copy_up_us = copy_up_dur.as_nanos() as f64 / 1000.0;

            // Subsequent write: file already in upper layer, zero copy-up overhead
            let t1 = Instant::now();
            handle.write(&view, 0, write_payload)?;
            let subsequent_dur = t1.elapsed();
            let subsequent_write_us = subsequent_dur.as_nanos() as f64 / 1000.0;

            let speedup_factor = if subsequent_write_us > 0.0 {
                initial_copy_up_us / subsequent_write_us
            } else {
                1.0
            };

            tier_results.push(CopyUpTierResult {
                file_size_bytes: *size,
                file_size_label: label.clone(),
                initial_copy_up_us,
                subsequent_write_us,
                speedup_factor,
            });
        }

        // 3. Measure streaming write throughput: Upper CoW vs Native Host FS
        let chunk_64k = vec![0xABu8; 64 * 1024];
        let chunks_count = stream_file_size / chunk_64k.len();
        let chunk_4k = [0xCDu8; 4 * 1024];

        let mut streaming_results = Vec::new();

        // Target A: Native Host FS
        {
            let native_stream_path = native_dir.join("native_stream.dat");
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&native_stream_path)?;

            // Sequential 64K writes
            let t_seq_start = Instant::now();
            for _ in 0..chunks_count {
                f.write_all(&chunk_64k)?;
            }
            let seq_dur = t_seq_start.elapsed();
            let seq_write_mb_s = (stream_file_size as f64 / (1024.0 * 1024.0)) / seq_dur.as_secs_f64();

            // Random 4K writes
            let max_blocks = (stream_file_size / chunk_4k.len()).max(1) as u64;
            let mut latencies = Vec::with_capacity(random_iterations);
            let t_rand_start = Instant::now();

            for i in 0..random_iterations {
                let block_idx = (i as u64).wrapping_mul(6364136223846793005) % max_blocks;
                let offset = block_idx * chunk_4k.len() as u64;

                let t0 = Instant::now();
                f.seek(SeekFrom::Start(offset))?;
                f.write_all(&chunk_4k)?;
                latencies.push(t0.elapsed().as_nanos() as u64);
            }
            let total_rand_dur = t_rand_start.elapsed();
            let hist = LatencyHistogram::from_samples(latencies);

            streaming_results.push(WriteStreamResult {
                target_name: "Native Host FS".to_string(),
                seq_write_mb_s,
                random_write_iops: (random_iterations as f64 / total_rand_dur.as_secs_f64()).round() as u64,
                random_write_p50_us: hist.p50_us(),
            });
        }

        // Target B: TarFS Upper CoW Layer
        {
            let cow_stream_rel = "upper_stream_benchmark.dat";
            // Pre-create file in view
            view.write(cow_stream_rel, 0, &[])?;
            let mut handle = view.open_file_with_flags(cow_stream_rel, libc::O_RDWR)?;

            // Sequential 64K writes on pre-opened handle
            let t_seq_start = Instant::now();
            let mut off = 0u64;
            for _ in 0..chunks_count {
                handle.write(&view, off, &chunk_64k)?;
                off += chunk_64k.len() as u64;
            }
            let seq_dur = t_seq_start.elapsed();
            let seq_write_mb_s = (stream_file_size as f64 / (1024.0 * 1024.0)) / seq_dur.as_secs_f64();

            // Random 4K writes on pre-opened handle
            let max_blocks = (stream_file_size / chunk_4k.len()).max(1) as u64;
            let mut latencies = Vec::with_capacity(random_iterations);
            let t_rand_start = Instant::now();

            for i in 0..random_iterations {
                let block_idx = (i as u64).wrapping_mul(6364136223846793005) % max_blocks;
                let offset = block_idx * chunk_4k.len() as u64;

                let t0 = Instant::now();
                handle.write(&view, offset, &chunk_4k)?;
                latencies.push(t0.elapsed().as_nanos() as u64);
            }
            let total_rand_dur = t_rand_start.elapsed();
            let hist = LatencyHistogram::from_samples(latencies);

            streaming_results.push(WriteStreamResult {
                target_name: "TarFS Upper CoW".to_string(),
                seq_write_mb_s,
                random_write_iops: (random_iterations as f64 / total_rand_dur.as_secs_f64()).round() as u64,
                random_write_p50_us: hist.p50_us(),
            });
        }

        Ok(Box::new(WriteCowReport {
            machine: MachineInfo::default(),
            tiers: tier_results,
            streaming: streaming_results,
        }))
    }
}
