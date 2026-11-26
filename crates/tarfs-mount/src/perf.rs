//! Mounted Filesystem Performance Benchmark Harness.
//!
//! Generates a deterministic corpus with uneven file sizes (~2-3 GiB total across 10,000 files),
//! and benchmarks sequential writes, sequential reads, and concurrent random-read streams
//! comparing native host filesystem access against TarFS mounted backends under comparable cache conditions.

use anyhow::{ anyhow, Result };
use std::fs;
use std::path::Path;
use std::sync::atomic::{ AtomicU64, Ordering };
use std::sync::Arc;
use std::time::{ Duration, Instant };

use crate::local_mount::LocalMountHandle;

/// Configuration for the mounted performance benchmark run.
#[derive(Debug, Clone)]
pub struct BenchmarkConfig {
    pub file_count: usize,
    pub concurrent_read_streams: usize,
    pub random_reads_per_stream: usize,
    pub chunk_size: usize,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            file_count: 10_000,
            concurrent_read_streams: 4,
            random_reads_per_stream: 1_000,
            chunk_size: 64 * 1024,
        }
    }
}

impl BenchmarkConfig {
    /// Fast configuration for unit/integration regression testing.
    pub fn fast() -> Self {
        Self {
            file_count: 100,
            concurrent_read_streams: 2,
            random_reads_per_stream: 50,
            chunk_size: 16 * 1024,
        }
    }
}

/// Statistics on file sizes across the generated corpus.
#[derive(Debug, Clone, Default)]
pub struct CorpusStats {
    pub total_files: usize,
    pub total_bytes: u64,
    pub min_bytes: u64,
    pub p50_bytes: u64,
    pub p90_bytes: u64,
    pub p99_bytes: u64,
    pub max_bytes: u64,
}

/// Summary metrics for an execution phase.
#[derive(Debug, Clone, Default)]
pub struct PhaseResult {
    pub total_ops: usize,
    pub total_bytes: u64,
    pub duration: Duration,
    pub throughput_mb_s: f64,
    pub ops_per_sec: f64,
    pub p50_latency_us: u64,
    pub p90_latency_us: u64,
    pub p99_latency_us: u64,
    pub max_latency_us: u64,
}

/// Environment and machine hardware information.
#[derive(Debug, Clone, Default)]
pub struct MachineInfo {
    pub os: String,
    pub arch: String,
    pub cpu_count: usize,
}

/// Overall benchmark report comparing native storage and TarFS mounted access.
#[derive(Debug, Clone, Default)]
pub struct BenchmarkReport {
    pub machine: MachineInfo,
    pub corpus: CorpusStats,
    pub native_seq_write: PhaseResult,
    pub tarfs_seq_write: PhaseResult,
    pub native_seq_read: PhaseResult,
    pub tarfs_seq_read: PhaseResult,
    pub native_rand_read: PhaseResult,
    pub tarfs_rand_read: PhaseResult,
}

/// Deterministic file metadata generator for the benchmark corpus.
#[derive(Debug, Clone)]
pub struct CorpusItem {
    pub rel_path: String,
    pub size: usize,
    pub seed: u64,
}

pub struct DeterministicCorpus;

impl DeterministicCorpus {
    /// Generate a deterministic list of file items with an uneven distribution:
    /// - 70% Small: 1 KiB to 32 KiB
    /// - 25% Medium: 64 KiB to 512 KiB
    /// - 5% Large: 1 MiB to 8 MiB (scaling to ~3.0 GiB for 10,000 files)
    pub fn generate_items(count: usize) -> (Vec<CorpusItem>, CorpusStats) {
        let mut items = Vec::with_capacity(count);
        let mut sizes = Vec::with_capacity(count);
        let mut total_bytes: u64 = 0;

        for i in 0..count {
            // Deterministic LCG
            let seed = (i as u64)
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);

            let bucket = (seed >> 16) % 100;
            let size = if bucket < 70 {
                // Small: 1 KiB .. 32 KiB
                let span = 31 * 1024;
                1024 + ((seed % span) as usize)
            } else if bucket < 95 {
                // Medium: 64 KiB .. 512 KiB
                let span = (512 - 64) * 1024;
                64 * 1024 + ((seed % span) as usize)
            } else {
                // Large: 1 MiB .. 8 MiB
                let span = (8 - 1) * 1024 * 1024;
                1024 * 1024 + ((seed % span) as usize)
            };

            let dir_id = (seed >> 8) % 100;
            let rel_path = format!("corpus_dir_{dir_id:03}/file_{i:06}.dat");

            total_bytes += size as u64;
            sizes.push(size as u64);
            items.push(CorpusItem {
                rel_path,
                size,
                seed,
            });
        }

        sizes.sort_unstable();
        let stats = CorpusStats {
            total_files: count,
            total_bytes,
            min_bytes: sizes.first().copied().unwrap_or(0),
            p50_bytes: sizes.get(count * 50 / 100).copied().unwrap_or(0),
            p90_bytes: sizes.get(count * 90 / 100).copied().unwrap_or(0),
            p99_bytes: sizes.get(count * 99 / 100).copied().unwrap_or(0),
            max_bytes: sizes.last().copied().unwrap_or(0),
        };

        (items, stats)
    }

    /// Generate deterministic chunk buffer from file seed and offset.
    pub fn fill_buffer(seed: u64, offset: usize, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            let val = seed.wrapping_add((offset + i) as u64);
            *b = ((val ^ (val >> 8)) & 0xFF) as u8;
        }
    }
}

/// Compute percentile from a sorted list of latencies in microseconds.
fn calc_percentiles(mut lats: Vec<u64>) -> (u64, u64, u64, u64) {
    if lats.is_empty() {
        return (0, 0, 0, 0);
    }
    lats.sort_unstable();
    let n = lats.len();
    let p50 = lats[n * 50 / 100];
    let p90 = lats[n * 90 / 100];
    let p99 = lats[n * 99 / 100];
    let max = lats[n - 1];
    (p50, p90, p99, max)
}

/// Run sequential write benchmark into a native target directory.
pub fn benchmark_sequential_write(
    target_dir: &Path,
    items: &[CorpusItem],
    chunk_size: usize,
) -> Result<PhaseResult> {
    let mut latencies = Vec::with_capacity(items.len());
    let mut total_bytes: u64 = 0;
    let mut buf = vec![0u8; chunk_size];

    let start = Instant::now();
    for item in items {
        let op_start = Instant::now();
        let full_path = target_dir.join(&item.rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::File::create(&full_path)?;

        let mut written = 0;
        while written < item.size {
            let to_write = (item.size - written).min(chunk_size);
            DeterministicCorpus::fill_buffer(item.seed, written, &mut buf[..to_write]);
            use std::io::Write;
            file.write_all(&buf[..to_write])?;
            written += to_write;
        }
        use std::io::Write;
        file.flush()?;

        total_bytes += item.size as u64;
        latencies.push(op_start.elapsed().as_micros() as u64);
    }
    let duration = start.elapsed();
    let (p50, p90, p99, max) = calc_percentiles(latencies);

    let secs = duration.as_secs_f64().max(0.000001);
    let throughput_mb_s = (total_bytes as f64) / (1024.0 * 1024.0) / secs;
    let ops_per_sec = (items.len() as f64) / secs;

    Ok(PhaseResult {
        total_ops: items.len(),
        total_bytes,
        duration,
        throughput_mb_s,
        ops_per_sec,
        p50_latency_us: p50,
        p90_latency_us: p90,
        p99_latency_us: p99,
        max_latency_us: max,
    })
}

/// Run sequential write benchmark through TarFS mount, synchronizing into VFS CoW state
/// and committing an encrypted snapshot (.tar archive + XChaCha20-Poly1305 + SQLite index).
pub fn benchmark_mounted_sequential_write(
    mount: &LocalMountHandle,
    items: &[CorpusItem],
    chunk_size: usize,
) -> Result<PhaseResult> {
    let mut latencies = Vec::with_capacity(items.len());
    let mut total_bytes: u64 = 0;
    let mut buf = vec![0u8; chunk_size];

    let start = Instant::now();
    for item in items {
        let op_start = Instant::now();
        let full_path = mount.mount_point.join(&item.rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::File::create(&full_path)?;

        let mut written = 0;
        while written < item.size {
            let to_write = (item.size - written).min(chunk_size);
            DeterministicCorpus::fill_buffer(item.seed, written, &mut buf[..to_write]);
            use std::io::Write;
            file.write_all(&buf[..to_write])?;
            written += to_write;
        }
        use std::io::Write;
        file.flush()?;

        total_bytes += item.size as u64;
        latencies.push(op_start.elapsed().as_micros() as u64);
    }

    // Ingest all dirty files into TarFS VFS CoW state
    mount.sync_from_mount_dir()?;

    // Commit snapshot: chunk into 64 KiB blocks, encrypt with XChaCha20-Poly1305, compute BLAKE3 tags, build SQLite index
    mount.view.snapshot("Mounted benchmark snapshot", false)?;

    let duration = start.elapsed();
    let (p50, p90, p99, max) = calc_percentiles(latencies);

    let secs = duration.as_secs_f64().max(0.000001);
    let throughput_mb_s = (total_bytes as f64) / (1024.0 * 1024.0) / secs;
    let ops_per_sec = (items.len() as f64) / secs;

    Ok(PhaseResult {
        total_ops: items.len(),
        total_bytes,
        duration,
        throughput_mb_s,
        ops_per_sec,
        p50_latency_us: p50,
        p90_latency_us: p90,
        p99_latency_us: p99,
        max_latency_us: max,
    })
}

/// Run sequential read benchmark from a native target directory.
pub fn benchmark_sequential_read(
    target_dir: &Path,
    items: &[CorpusItem],
    chunk_size: usize,
) -> Result<PhaseResult> {
    let mut latencies = Vec::with_capacity(items.len());
    let mut total_bytes: u64 = 0;
    let mut buf = vec![0u8; chunk_size];

    let start = Instant::now();
    for item in items {
        let op_start = Instant::now();
        let full_path = target_dir.join(&item.rel_path);
        let mut file = fs::File::open(&full_path)?;

        let mut read_bytes = 0;
        use std::io::Read;
        while read_bytes < item.size {
            let to_read = (item.size - read_bytes).min(chunk_size);
            let n = file.read(&mut buf[..to_read])?;
            if n == 0 {
                break;
            }
            read_bytes += n;
        }

        total_bytes += read_bytes as u64;
        latencies.push(op_start.elapsed().as_micros() as u64);
    }
    let duration = start.elapsed();
    let (p50, p90, p99, max) = calc_percentiles(latencies);

    let secs = duration.as_secs_f64().max(0.000001);
    let throughput_mb_s = (total_bytes as f64) / (1024.0 * 1024.0) / secs;
    let ops_per_sec = (items.len() as f64) / secs;

    Ok(PhaseResult {
        total_ops: items.len(),
        total_bytes,
        duration,
        throughput_mb_s,
        ops_per_sec,
        p50_latency_us: p50,
        p90_latency_us: p90,
        p99_latency_us: p99,
        max_latency_us: max,
    })
}

/// Run sequential read benchmark through TarFS mount handles, reading encrypted layer chunks
/// through `IndexedTarReader` with XChaCha20-Poly1305 decryption and SQLite cache index lookups.
pub fn benchmark_mounted_sequential_read(
    mount: &LocalMountHandle,
    items: &[CorpusItem],
    chunk_size: usize,
) -> Result<PhaseResult> {
    let mut latencies = Vec::with_capacity(items.len());
    let mut total_bytes: u64 = 0;

    let start = Instant::now();
    for item in items {
        let op_start = Instant::now();
        let hid = mount.open_file_handle(&item.rel_path)?;

        let mut offset = 0u64;
        while offset < item.size as u64 {
            let to_read = ((item.size as u64) - offset).min(chunk_size as u64) as usize;
            let bytes = mount.read_file_handle(hid, offset, to_read)?;
            if bytes.is_empty() {
                break;
            }
            total_bytes += bytes.len() as u64;
            offset += bytes.len() as u64;
        }

        mount.close_file_handle(hid)?;
        latencies.push(op_start.elapsed().as_micros() as u64);
    }

    let duration = start.elapsed();
    let (p50, p90, p99, max) = calc_percentiles(latencies);

    let secs = duration.as_secs_f64().max(0.000001);
    let throughput_mb_s = (total_bytes as f64) / (1024.0 * 1024.0) / secs;
    let ops_per_sec = (items.len() as f64) / secs;

    Ok(PhaseResult {
        total_ops: items.len(),
        total_bytes,
        duration,
        throughput_mb_s,
        ops_per_sec,
        p50_latency_us: p50,
        p90_latency_us: p90,
        p99_latency_us: p99,
        max_latency_us: max,
    })
}

/// Run concurrent random-read streams across native files in a target directory.
pub fn benchmark_concurrent_random_reads(
    target_dir: &Path,
    items: &[CorpusItem],
    streams: usize,
    reads_per_stream: usize,
    chunk_size: usize,
) -> Result<PhaseResult> {
    let target_dir = target_dir.to_path_buf();
    let items = Arc::new(items.to_vec());
    let total_bytes_atomic = Arc::new(AtomicU64::new(0));

    let start = Instant::now();
    let mut handles = Vec::with_capacity(streams);

    for stream_id in 0..streams {
        let items_clone = items.clone();
        let target_dir_clone = target_dir.clone();
        let bytes_atomic = total_bytes_atomic.clone();

        let handle = std::thread::spawn(move || -> Result<Vec<u64>> {
            let mut latencies = Vec::with_capacity(reads_per_stream);
            let mut buf = vec![0u8; chunk_size];
            let count = items_clone.len();

            for r in 0..reads_per_stream {
                let op_start = Instant::now();
                let seed = ((stream_id as u64) << 32) | (r as u64);
                let idx = ((seed.wrapping_mul(48271)) % (count as u64)) as usize;
                let item = &items_clone[idx];

                let file_path = target_dir_clone.join(&item.rel_path);
                if let Ok(mut file) = fs::File::open(&file_path) {
                    use std::io::{ Read, Seek, SeekFrom };
                    let max_offset = item.size.saturating_sub(chunk_size);
                    let offset = if max_offset > 0 {
                        (seed.wrapping_mul(16807) % (max_offset as u64)) as u64
                    } else {
                        0
                    };

                    let _ = file.seek(SeekFrom::Start(offset));
                    let read_len = (item.size.saturating_sub(offset as usize)).min(chunk_size);
                    if let Ok(n) = file.read(&mut buf[..read_len]) {
                        bytes_atomic.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
                latencies.push(op_start.elapsed().as_micros() as u64);
            }
            Ok(latencies)
        });
        handles.push(handle);
    }

    let mut all_latencies = Vec::with_capacity(streams * reads_per_stream);
    for h in handles {
        let lats = h.join().map_err(|_| anyhow!("Thread panicked during random read"))??;
        all_latencies.extend(lats);
    }

    let duration = start.elapsed();
    let total_ops = all_latencies.len();
    let total_bytes = total_bytes_atomic.load(Ordering::Relaxed);
    let (p50, p90, p99, max) = calc_percentiles(all_latencies);

    let secs = duration.as_secs_f64().max(0.000001);
    let throughput_mb_s = (total_bytes as f64) / (1024.0 * 1024.0) / secs;
    let ops_per_sec = (total_ops as f64) / secs;

    Ok(PhaseResult {
        total_ops,
        total_bytes,
        duration,
        throughput_mb_s,
        ops_per_sec,
        p50_latency_us: p50,
        p90_latency_us: p90,
        p99_latency_us: p99,
        max_latency_us: max,
    })
}

/// Run concurrent random-read streams through TarFS mounted handles, decrypting chunks
/// from the encrypted backing .tar layers in parallel under multithreaded lock contention.
pub fn benchmark_mounted_concurrent_random_reads(
    mount: Arc<LocalMountHandle>,
    items: &[CorpusItem],
    streams: usize,
    reads_per_stream: usize,
    chunk_size: usize,
) -> Result<PhaseResult> {
    let items = Arc::new(items.to_vec());
    let total_bytes_atomic = Arc::new(AtomicU64::new(0));

    let start = Instant::now();
    let mut handles = Vec::with_capacity(streams);

    for stream_id in 0..streams {
        let items_clone = items.clone();
        let mount_clone = mount.clone();
        let bytes_atomic = total_bytes_atomic.clone();

        let handle = std::thread::spawn(move || -> Result<Vec<u64>> {
            let mut latencies = Vec::with_capacity(reads_per_stream);
            let count = items_clone.len();

            for r in 0..reads_per_stream {
                let op_start = Instant::now();
                let seed = ((stream_id as u64) << 32) | (r as u64);
                let idx = ((seed.wrapping_mul(48271)) % (count as u64)) as usize;
                let item = &items_clone[idx];

                if let Ok(hid) = mount_clone.open_file_handle(&item.rel_path) {
                    let max_offset = item.size.saturating_sub(chunk_size);
                    let offset = if max_offset > 0 {
                        (seed.wrapping_mul(16807) % (max_offset as u64)) as u64
                    } else {
                        0
                    };
                    let read_len = (item.size.saturating_sub(offset as usize)).min(chunk_size);
                    if let Ok(bytes) = mount_clone.read_file_handle(hid, offset, read_len) {
                        bytes_atomic.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    }
                    let _ = mount_clone.close_file_handle(hid);
                }
                latencies.push(op_start.elapsed().as_micros() as u64);
            }
            Ok(latencies)
        });
        handles.push(handle);
    }

    let mut all_latencies = Vec::with_capacity(streams * reads_per_stream);
    for h in handles {
        let lats = h.join().map_err(|_| anyhow!("Thread panicked during random read"))??;
        all_latencies.extend(lats);
    }

    let duration = start.elapsed();
    let total_ops = all_latencies.len();
    let total_bytes = total_bytes_atomic.load(Ordering::Relaxed);
    let (p50, p90, p99, max) = calc_percentiles(all_latencies);

    let secs = duration.as_secs_f64().max(0.000001);
    let throughput_mb_s = (total_bytes as f64) / (1024.0 * 1024.0) / secs;
    let ops_per_sec = (total_ops as f64) / secs;

    Ok(PhaseResult {
        total_ops,
        total_bytes,
        duration,
        throughput_mb_s,
        ops_per_sec,
        p50_latency_us: p50,
        p90_latency_us: p90,
        p99_latency_us: p99,
        max_latency_us: max,
    })
}

/// Retrieve host machine information.
pub fn get_machine_info() -> MachineInfo {
    MachineInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_count: std::thread::available_parallelism().map(|p| p.get()).unwrap_or(1),
    }
}
