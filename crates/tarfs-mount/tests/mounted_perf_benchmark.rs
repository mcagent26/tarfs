//! Mounted Filesystem Performance Benchmark Suite.
//!
//! NOTE: Per project decision, this initial benchmark harness is marked for redesign
//! and deferred to current (End-to-End Performance Benchmarking, Optimization & Stress Testing).
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::sync::Arc;
use tarfs_mount::perf::*;
use tarfs_mount::LocalMountHandle;
use tarfs_vfs::VaultManager;

#[test]
fn test_mounted_perf_fast_conformance() {
    let tmp = tempfile::tempdir().unwrap();
    let native_dir = tmp.path().join("native");
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");

    fs::create_dir_all(&native_dir).unwrap();
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    let mount = Arc::new(LocalMountHandle::mount_local(view, mount_dir).unwrap());

    let config = BenchmarkConfig::fast();
    let (items, stats) = DeterministicCorpus::generate_items(config.file_count);
    assert_eq!(stats.total_files, config.file_count);
    assert!(stats.total_bytes > 0);

    // 1. Sequential Write: Native Storage vs Mounted TarFS (with VFS sync & encrypted snapshot)
    let native_write = benchmark_sequential_write(&native_dir, &items, config.chunk_size).unwrap();
    let mounted_write = benchmark_mounted_sequential_write(&mount, &items, config.chunk_size).unwrap();
    assert_eq!(native_write.total_ops, config.file_count);
    assert_eq!(mounted_write.total_ops, config.file_count);

    // 2. Sequential Read: Native Storage vs Mounted TarFS (decrypted from layer archive)
    let native_read = benchmark_sequential_read(&native_dir, &items, config.chunk_size).unwrap();
    let mounted_read = benchmark_mounted_sequential_read(&mount, &items, config.chunk_size).unwrap();
    assert_eq!(native_read.total_ops, config.file_count);
    assert_eq!(mounted_read.total_ops, config.file_count);

    // 3. Concurrent Random Reads: Native Storage vs Mounted TarFS
    let native_rand = benchmark_concurrent_random_reads(
        &native_dir,
        &items,
        config.concurrent_read_streams,
        config.random_reads_per_stream,
        config.chunk_size,
    )
    .unwrap();
    let mounted_rand = benchmark_mounted_concurrent_random_reads(
        mount.clone(),
        &items,
        config.concurrent_read_streams,
        config.random_reads_per_stream,
        config.chunk_size,
    )
    .unwrap();
    assert_eq!(
        native_rand.total_ops,
        config.concurrent_read_streams * config.random_reads_per_stream
    );
    assert_eq!(
        mounted_rand.total_ops,
        config.concurrent_read_streams * config.random_reads_per_stream
    );
}

#[test]
#[ignore = "Initial current benchmark (slated for redesign and deferred to current). Run with `cargo test -p tarfs-mount --test mounted_perf_benchmark -- --ignored --nocapture`"]
fn test_mounted_perf_full_acceptance_benchmark() {
    let tmp = tempfile::tempdir().unwrap();
    let native_dir = tmp.path().join("native_benchmark");
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_benchmark");

    fs::create_dir_all(&native_dir).unwrap();
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    let mount = Arc::new(LocalMountHandle::mount_local(view, mount_dir).unwrap());

    let config = BenchmarkConfig::default(); // 10,000 files, 4 streams, 1,000 reads/stream
    let (items, stats) = DeterministicCorpus::generate_items(config.file_count);

    println!("\n========================================================");
    println!(" TARFS STAGE 4 MOUNTED FILESYSTEM ACCEPTANCE BENCHMARK");
    println!("========================================================");
    let machine = get_machine_info();
    println!("Machine: OS={}, Arch={}, CPUs={}", machine.os, machine.arch, machine.cpu_count);
    println!("Corpus: Total Files = {}", stats.total_files);
    println!("Corpus: Total Size  = {:.2} GiB ({} bytes)", (stats.total_bytes as f64) / (1024.0 * 1024.0 * 1024.0), stats.total_bytes);
    println!("Corpus: Min Size    = {} bytes", stats.min_bytes);
    println!("Corpus: p50 Size    = {} bytes", stats.p50_bytes);
    println!("Corpus: p90 Size    = {} bytes", stats.p90_bytes);
    println!("Corpus: p99 Size    = {} bytes", stats.p99_bytes);
    println!("Corpus: Max Size    = {} bytes", stats.max_bytes);
    println!("--------------------------------------------------------");

    // Phase 1: Sequential Write (Native APFS vs Mounted TarFS with VFS ingestion + encrypted snapshot)
    println!("[Phase 1/3] Benchmarking Sequential Writes ({} files)...", config.file_count);
    let native_write = benchmark_sequential_write(&native_dir, &items, config.chunk_size).unwrap();
    let mounted_write = benchmark_mounted_sequential_write(&mount, &items, config.chunk_size).unwrap();
    println!("  Native Storage:   {:.2} MB/s | {:.0} ops/s | p50: {} µs | p90: {} µs | p99: {} µs | max: {} µs",
        native_write.throughput_mb_s, native_write.ops_per_sec,
        native_write.p50_latency_us, native_write.p90_latency_us, native_write.p99_latency_us, native_write.max_latency_us);
    println!("  Mounted (Local):  {:.2} MB/s | {:.0} ops/s | p50: {} µs | p90: {} µs | p99: {} µs | max: {} µs",
        mounted_write.throughput_mb_s, mounted_write.ops_per_sec,
        mounted_write.p50_latency_us, mounted_write.p90_latency_us, mounted_write.p99_latency_us, mounted_write.max_latency_us);

    // Phase 2: Sequential Read (Native APFS vs Mounted TarFS reading encrypted layer chunks)
    println!("[Phase 2/3] Benchmarking Sequential Reads ({} files)...", config.file_count);
    let native_read = benchmark_sequential_read(&native_dir, &items, config.chunk_size).unwrap();
    let mounted_read = benchmark_mounted_sequential_read(&mount, &items, config.chunk_size).unwrap();
    println!("  Native Storage:   {:.2} MB/s | {:.0} ops/s | p50: {} µs | p90: {} µs | p99: {} µs | max: {} µs",
        native_read.throughput_mb_s, native_read.ops_per_sec,
        native_read.p50_latency_us, native_read.p90_latency_us, native_read.p99_latency_us, native_read.max_latency_us);
    println!("  Mounted (Local):  {:.2} MB/s | {:.0} ops/s | p50: {} µs | p90: {} µs | p99: {} µs | max: {} µs",
        mounted_read.throughput_mb_s, mounted_read.ops_per_sec,
        mounted_read.p50_latency_us, mounted_read.p90_latency_us, mounted_read.p99_latency_us, mounted_read.max_latency_us);

    // Phase 3: Concurrent Random Reads (4 streams x 1,000 reads on native vs decrypting layer chunks)
    println!("[Phase 3/3] Benchmarking Concurrent Random Reads ({} streams x {} reads)...",
        config.concurrent_read_streams, config.random_reads_per_stream);
    let native_rand = benchmark_concurrent_random_reads(
        &native_dir,
        &items,
        config.concurrent_read_streams,
        config.random_reads_per_stream,
        config.chunk_size,
    ).unwrap();
    let mounted_rand = benchmark_mounted_concurrent_random_reads(
        mount.clone(),
        &items,
        config.concurrent_read_streams,
        config.random_reads_per_stream,
        config.chunk_size,
    ).unwrap();
    println!("  Native Storage:   {:.2} MB/s | {:.0} ops/s | p50: {} µs | p90: {} µs | p99: {} µs | max: {} µs",
        native_rand.throughput_mb_s, native_rand.ops_per_sec,
        native_rand.p50_latency_us, native_rand.p90_latency_us, native_rand.p99_latency_us, native_rand.max_latency_us);
    println!("  Mounted (Local):  {:.2} MB/s | {:.0} ops/s | p50: {} µs | p90: {} µs | p99: {} µs | max: {} µs",
        mounted_rand.throughput_mb_s, mounted_rand.ops_per_sec,
        mounted_rand.p50_latency_us, mounted_rand.p90_latency_us, mounted_rand.p99_latency_us, mounted_rand.max_latency_us);
    println!("========================================================\n");
}
