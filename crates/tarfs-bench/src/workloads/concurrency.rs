//! Multi-threaded reader concurrency and thread-scaling benchmark (`concurrency_read`).
//!
//! Evaluates aggregated read throughput (MB/s) and lock contention across 1, 2, and 4
//! concurrent reader threads executing parallel AEAD decryption pipelines on TarFS layers.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Barrier};
use std::time::Instant;
use tarfs_vfs::VaultManager;

use crate::config::BenchmarkConfig;
use crate::harness::{LatencyHistogram, MachineInfo};
use crate::workloads::{Workload, WorkloadReport};

const CHUNK_64K: usize = 64 * 1024;

/// Measurement results for a specific thread concurrency tier (e.g. T=1, T=2, T=4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcurrencyTierResult {
    /// Number of concurrent reader threads.
    pub thread_count: usize,
    /// Native Host FS aggregated throughput in MB/s.
    pub native_mb_s: f64,
    /// TarFS Upper CoW aggregated throughput in MB/s.
    pub cow_mb_s: f64,
    /// TarFS Tar Archive (AEAD) aggregated throughput in MB/s.
    pub tar_mb_s: f64,
    /// TarFS Tar Archive p50 read latency in microseconds.
    pub tar_p50_us: f64,
    /// TarFS Tar Archive p99 read latency in microseconds.
    pub tar_p99_us: f64,
    /// Scaling speedup relative to single-thread TarFS throughput (`T_speedup = Throughput(T) / Throughput(1)`).
    pub tar_speedup: f64,
}

/// Full aggregated report for multi-threaded read concurrency.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcurrencyReport {
    pub machine: MachineInfo,
    pub file_size_bytes: u64,
    pub tiers: Vec<ConcurrencyTierResult>,
}

impl WorkloadReport for ConcurrencyReport {
    fn name(&self) -> &str {
        "concurrency_read"
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("\n====================================================================================================\n");
        out.push_str(" TARFS BENCHMARK: MULTI-THREADED READER CONCURRENCY & AEAD DECRYPTION SCALING\n");
        out.push_str("====================================================================================================\n");
        out.push_str(&format!(
            "Machine: OS={}, Arch={}, CPUs={} | File Size per Thread: {:.2} MiB\n",
            self.machine.os,
            self.machine.arch,
            self.machine.cpu_count,
            (self.file_size_bytes as f64) / (1024.0 * 1024.0)
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "{:<10} | {:<16} | {:<16} | {:<22} | {:<10}\n",
            "Threads", "Native MB/s", "Upper CoW MB/s", "Tar Archive (AEAD)", "Speedup"
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");

        for t in &self.tiers {
            let tar_str = format!("{:.1} MB/s (p50={:.0}µs)", t.tar_mb_s, t.tar_p50_us);
            out.push_str(&format!(
                "{:<10} | {:>13.1} MB/s | {:>13.1} MB/s | {:>22} | {:>8.2}x\n",
                format!("T = {}", t.thread_count),
                t.native_mb_s,
                t.cow_mb_s,
                tar_str,
                t.tar_speedup
            ));
        }
        out.push_str("====================================================================================================\n");
        out
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Multi-Threaded Reader Concurrency & AEAD Decryption Scaling\n");
        out.push_str(&format!(
            "- **Machine**: {} ({}), {} CPUs\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("- **Workload Target**: Concurrent multi-core XChaCha20-Poly1305 AEAD decryption on shared immutable tar layers\n\n");
        out.push_str("| Concurrent Threads | Native APFS (MB/s) | TarFS Upper CoW (MB/s) | TarFS Tar Archive (MB/s) | p50 Latency (µs) | Multi-Core Speedup |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");

        for t in &self.tiers {
            out.push_str(&format!(
                "| **T = {}** | {:.1} MB/s | {:.1} MB/s | {:.1} MB/s | {:.1} µs | {:.2}x |\n",
                t.thread_count,
                t.native_mb_s,
                t.cow_mb_s,
                t.tar_mb_s,
                t.tar_p50_us,
                t.tar_speedup
            ));
        }
        out.push_str("\n");
        out
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Workload implementation for `concurrency_read`.
pub struct ConcurrencyWorkload;

impl Workload for ConcurrencyWorkload {
    fn name(&self) -> &'static str {
        "concurrency_read"
    }

    fn description(&self) -> &'static str {
        "Measures multi-threaded reader throughput and AEAD decryption scalability across 1, 2, and 4 threads"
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

        let test_file_rel = "concurrent_stream/dataset.dat";
        let native_file_path = native_dir.join(test_file_rel);
        if let Some(parent) = native_file_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut pattern_buf = vec![0u8; CHUNK_64K];
        for (i, b) in pattern_buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(41).wrapping_add(19);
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

        let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "bench_passphrase", None)
            .with_context(|| "Failed initializing vault for concurrency_read")?;
        let view = mgr.open_view("main")
            .with_context(|| "Failed opening view for concurrency_read")?;

        let items: [(&str, &std::path::Path); 1] = [(test_file_rel, &native_file_path)];
        view.ingest_files_from_disk(&items)?;
        view.snapshot("commit layer for concurrency benchmark", false)?;

        let cow_file_rel = "concurrent_cow/dataset.dat";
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

        // Pre-warm pass for equal cache conditions
        {
            let native_file = fs::File::open(&native_file_path)?;
            let cow_h = view.open_file_with_flags(cow_file_rel, libc::O_RDONLY)?;
            let tar_h = view.open_file_with_flags(test_file_rel, libc::O_RDONLY)?;
            let mut warmup_buf = vec![0u8; CHUNK_64K];
            let mut off = 0u64;
            while off < file_size_bytes {
                let read_len = (file_size_bytes - off).min(CHUNK_64K as u64) as usize;
                let _ = native_file.read_at(&mut warmup_buf[..read_len], off);
                let _ = cow_h.read(&view, off, &mut warmup_buf[..read_len]);
                let _ = tar_h.read(&view, off, &mut warmup_buf[..read_len]);
                off += read_len as u64;
            }
        }

        let thread_tiers = vec![1, 2, 4];
        let mut tiers = Vec::with_capacity(thread_tiers.len());
        let mut base_tar_throughput = 1.0;

        for &threads in &thread_tiers {
            // 1. Native multi-threaded read
            let native_p = native_file_path.clone();
            let native_mb_s = run_multithreaded_test(threads, file_size_bytes, move || {
                let f = fs::File::open(&native_p).unwrap();
                move |offset, buf| f.read_at(buf, offset).map_err(|e| anyhow::anyhow!(e))
            })?.0;

            // 2. CoW multi-threaded read
            let view_cow = view.clone();
            let cow_mb_s = run_multithreaded_test(threads, file_size_bytes, move || {
                let v = view_cow.clone();
                let h = v.open_file_with_flags(cow_file_rel, libc::O_RDONLY).unwrap();
                move |offset, buf| h.read(&v, offset, buf)
            })?.0;

            // 3. Tar Archive AEAD multi-threaded read
            let view_tar = view.clone();
            let (tar_mb_s, tar_latencies) = run_multithreaded_test(threads, file_size_bytes, move || {
                let v = view_tar.clone();
                let h = v.open_file_with_flags(test_file_rel, libc::O_RDONLY).unwrap();
                move |offset, buf| h.read(&v, offset, buf)
            })?;

            let tar_hist = LatencyHistogram::from_samples(tar_latencies);
            if threads == 1 {
                base_tar_throughput = tar_mb_s.max(1.0);
            }
            let tar_speedup = tar_mb_s / base_tar_throughput;

            tiers.push(ConcurrencyTierResult {
                thread_count: threads,
                native_mb_s,
                cow_mb_s,
                tar_mb_s,
                tar_p50_us: tar_hist.p50_us(),
                tar_p99_us: tar_hist.p99_us(),
                tar_speedup,
            });
        }

        if config.target_dir.is_none() {
            let _ = fs::remove_dir_all(&base_tmp);
        }

        Ok(Box::new(ConcurrencyReport {
            machine,
            file_size_bytes,
            tiers,
        }))
    }
}

/// Helper executing concurrent read streams across `thread_count` worker threads using a rendezvous barrier.
fn run_multithreaded_test<Factory, Reader>(
    thread_count: usize,
    file_size_bytes: u64,
    reader_factory: Factory,
) -> Result<(f64, Vec<u64>)>
where
    Factory: Fn() -> Reader + Send + Sync + 'static,
    Reader: FnMut(u64, &mut [u8]) -> Result<usize> + Send + 'static,
{
    let barrier = Arc::new(Barrier::new(thread_count + 1));
    let factory = Arc::new(reader_factory);

    let mut thread_handles = Vec::with_capacity(thread_count);

    for _ in 0..thread_count {
        let b = barrier.clone();
        let fac = factory.clone();
        thread_handles.push(std::thread::spawn(move || {
            let mut reader = fac();
            let mut buf = vec![0u8; CHUNK_64K];
            let mut latencies = Vec::new();
            let mut total_bytes = 0u64;

            // Wait at barrier so all threads begin I/O simultaneously
            b.wait();

            let mut offset = 0u64;
            while offset < file_size_bytes {
                let read_len = (file_size_bytes - offset).min(CHUNK_64K as u64) as usize;
                let t0 = Instant::now();
                let n = reader(offset, &mut buf[..read_len])?;
                latencies.push(t0.elapsed().as_nanos() as u64);
                if n == 0 {
                    break;
                }
                offset += n as u64;
                total_bytes += n as u64;
            }

            Ok::<_, anyhow::Error>((total_bytes, latencies))
        }));
    }

    // Release all threads simultaneously
    let wall_clock_start = Instant::now();
    barrier.wait();

    let mut aggregated_bytes = 0u64;
    let mut all_latencies = Vec::new();

    for h in thread_handles {
        let (bytes, mut lats) = h.join().map_err(|_| anyhow::anyhow!("Reader thread panicked"))??;
        aggregated_bytes += bytes;
        all_latencies.append(&mut lats);
    }

    let elapsed = wall_clock_start.elapsed().as_secs_f64();
    let throughput_mb_s = if elapsed > 0.0 {
        (aggregated_bytes as f64) / (1024.0 * 1024.0 * elapsed)
    } else {
        0.0
    };

    Ok((throughput_mb_s, all_latencies))
}
