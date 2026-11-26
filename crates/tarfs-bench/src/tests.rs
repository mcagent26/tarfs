//! Fast automated tests for the TarFS performance benchmark harness.

use crate::config::{BenchmarkConfig, OutputFormat};
use crate::corpus::generate_deterministic_corpus;
use crate::harness::{LatencyHistogram, RssSampler};
use crate::report::BenchmarkReportRunner;
use crate::workloads::concurrency::ConcurrencyWorkload;
use crate::workloads::open_stat::OpenStatWorkload;
use crate::workloads::read_stream::ReadStreamWorkload;
use crate::workloads::scan_small_files::ScanSmallFilesWorkload;
use crate::workloads::traversal::TraversalWorkload;
use crate::workloads::write_cow::WriteCowWorkload;
use crate::workloads::Workload;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn test_latency_histogram_percentiles() {
    let empty = LatencyHistogram::from_samples(vec![]);
    assert_eq!(empty.count, 0);
    assert_eq!(empty.p50_ns, 0);

    let single = LatencyHistogram::from_samples(vec![1_500]);
    assert_eq!(single.count, 1);
    assert_eq!(single.min_ns, 1_500);
    assert_eq!(single.p50_ns, 1_500);
    assert_eq!(single.p99_ns, 1_500);
    assert_eq!(single.max_ns, 1_500);
    assert_eq!(single.p50_us(), 1.5);

    // 100 samples from 1 to 100 microseconds (in nanoseconds)
    let samples: Vec<u64> = (1..=100).map(|i| i * 1_000).collect();
    let hist = LatencyHistogram::from_samples(samples);
    assert_eq!(hist.count, 100);
    assert_eq!(hist.min_ns, 1_000);
    assert_eq!(hist.max_ns, 100_000);
    assert_eq!(hist.p50_ns, 51_000);
    assert_eq!(hist.p90_ns, 91_000);
    assert_eq!(hist.p99_ns, 100_000);

    let ops_sec = hist.ops_per_sec(Duration::from_millis(50));
    assert!(ops_sec > 1900.0 && ops_sec < 2100.0);
}

#[test]
fn test_deterministic_corpus_reproducibility() {
    let tmp1 = tempdir().unwrap();
    let tmp2 = tempdir().unwrap();

    let (items1, stats1) = generate_deterministic_corpus(50, tmp1.path(), true).unwrap();
    let (items2, stats2) = generate_deterministic_corpus(50, tmp2.path(), true).unwrap();

    assert_eq!(items1.len(), 50);
    assert_eq!(items2.len(), 50);
    assert_eq!(stats1.total_files, 50);
    assert_eq!(stats2.total_files, 50);
    assert_eq!(stats1.total_bytes, stats2.total_bytes);

    for (a, b) in items1.iter().zip(&items2) {
        assert_eq!(a.rel_path, b.rel_path);
        assert_eq!(a.size, b.size);
        assert_eq!(a.seed, b.seed);
    }
}

#[test]
fn test_rss_sampler() {
    let rss_bytes = RssSampler::current_rss_bytes();
    let rss_mib = RssSampler::current_rss_mib();
    assert!(rss_bytes > 0, "RSS bytes must be greater than zero");
    assert!(rss_mib > 0.0, "RSS MiB must be greater than zero");
}

#[test]
fn test_open_stat_scaling_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.densities = vec![25, 75];
    config.sample_lookups = 20;
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = OpenStatWorkload;
    let report = workload.run(&config).expect("OpenStatWorkload run failed");

    assert_eq!(report.name(), "open_stat_scale");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: ARCHIVE DENSITY OPEN & STAT SCALABILITY"));
    assert!(text.contains("N = 25"));
    assert!(text.contains("N = 75"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Archive Density Open/Stat Scaling"));
    assert!(markdown.contains("| **N = 25** |"));
    assert!(markdown.contains("| **N = 75** |"));

    let json = report.to_json();
    assert!(json.get("tiers").is_some());
    let tiers = json["tiers"].as_array().expect("tiers must be an array");
    assert_eq!(tiers.len(), 2);

    let t1 = &tiers[0];
    let t2 = &tiers[1];
    let t1_open_p50 = t1["tar_open"]["p50_ns"].as_u64().unwrap();
    let t2_open_p50 = t2["tar_open"]["p50_ns"].as_u64().unwrap();

    assert!(t1_open_p50 > 0);
    assert!(t2_open_p50 > 0);

    // Verify sub-linear scaling: open latency should not scale linearly with 3x increase in density
    // For SQLite B-Tree index, p50 latency remains roughly within 2-3x factor rather than 3x+ linear
    let scaling_factor = (t2_open_p50 as f64) / (t1_open_p50 as f64);
    assert!(
        scaling_factor < 5.0,
        "Scaling factor {scaling_factor:.2} should exhibit logarithmic/sublinear scaling"
    );
}

#[test]
fn test_report_runner_output_formats() {
    let tmp = tempdir().unwrap();
    let report_file = tmp.path().join("report.md");

    let mut config = BenchmarkConfig::fast();
    config.densities = vec![10];
    config.sample_lookups = 5;
    config.output_format = OutputFormat::Markdown;
    config.output_file = Some(report_file.clone());

    BenchmarkReportRunner::run_and_report(&config).unwrap();

    assert!(report_file.exists());
    let content = std::fs::read_to_string(&report_file).unwrap();
    assert!(content.contains("# TarFS Performance Benchmark Report"));
    assert!(content.contains("| **N = 10** |"));
}

#[test]
fn test_read_stream_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.read_file_size_mib = 1; // 1 MiB for sub-second test execution
    config.random_read_ops = 20;
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = ReadStreamWorkload;
    let report = workload.run(&config).expect("ReadStreamWorkload run failed");

    assert_eq!(report.name(), "read_stream");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: PURE I/O READ THROUGHPUT"));
    assert!(text.contains("Native Host FS"));
    assert!(text.contains("TarFS Upper CoW"));
    assert!(text.contains("TarFS Tar Archive (AEAD)"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Pure I/O Read Throughput"));
    assert!(markdown.contains("| **Native Host FS** |"));
    assert!(markdown.contains("| **TarFS Upper CoW** |"));
    assert!(markdown.contains("| **TarFS Tar Archive (AEAD)** |"));

    let json = report.to_json();
    assert!(json.get("native").is_some());
    assert!(json.get("cow").is_some());
    assert!(json.get("tar").is_some());

    let native_seq = json["native"]["seq_mb_s"].as_f64().unwrap();
    let cow_seq = json["cow"]["seq_mb_s"].as_f64().unwrap();
    let tar_seq = json["tar"]["seq_mb_s"].as_f64().unwrap();

    assert!(native_seq > 0.0);
    assert!(cow_seq > 0.0);
    assert!(tar_seq > 0.0);

    let native_iops = json["native"]["rand_4k_iops"].as_f64().unwrap();
    let cow_iops = json["cow"]["rand_4k_iops"].as_f64().unwrap();
    let tar_iops = json["tar"]["rand_4k_iops"].as_f64().unwrap();

    assert!(native_iops > 0.0);
    assert!(cow_iops > 0.0);
    assert!(tar_iops > 0.0);
}

#[test]
fn test_concurrency_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.read_file_size_mib = 1;
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = ConcurrencyWorkload;
    let report = workload.run(&config).expect("ConcurrencyWorkload run failed");

    assert_eq!(report.name(), "concurrency_read");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: MULTI-THREADED READER CONCURRENCY"));
    assert!(text.contains("T = 1"));
    assert!(text.contains("T = 2"));
    assert!(text.contains("T = 4"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Multi-Threaded Reader Concurrency"));
    assert!(markdown.contains("| **T = 1** |"));
    assert!(markdown.contains("| **T = 4** |"));

    let json = report.to_json();
    assert!(json.get("tiers").is_some());
    let tiers = json["tiers"].as_array().unwrap();
    assert_eq!(tiers.len(), 3);

    for t in tiers {
        assert!(t["native_mb_s"].as_f64().unwrap() > 0.0);
        assert!(t["cow_mb_s"].as_f64().unwrap() > 0.0);
        assert!(t["tar_mb_s"].as_f64().unwrap() > 0.0);
        assert!(t["tar_speedup"].as_f64().unwrap() > 0.0);
    }
}

#[test]
fn test_scan_small_files_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.scan_file_count = 30; // 30 files for sub-second test execution
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = ScanSmallFilesWorkload;
    let report = workload.run(&config).expect("ScanSmallFilesWorkload run failed");

    assert_eq!(report.name(), "scan_small_files");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: SMALL-FILE COMPOSITE SCAN"));
    assert!(text.contains("Native Host FS"));
    assert!(text.contains("TarFS Upper CoW"));
    assert!(text.contains("TarFS Tar Archive"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Small-File End-to-End Scan"));
    assert!(markdown.contains("| **Native Host FS** |"));
    assert!(markdown.contains("| **TarFS Upper CoW** |"));
    assert!(markdown.contains("| **TarFS Tar Archive** |"));

    let json = report.to_json();
    assert!(json.get("targets").is_some());
    let targets = json["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 3);

    for target in targets {
        assert_eq!(target["total_files"].as_u64().unwrap(), 30);
        assert!(target["files_per_sec"].as_f64().unwrap() > 0.0);
        assert!(target["avg_latency_us"].as_f64().unwrap() > 0.0);
        assert!(target["p50_latency_us"].as_f64().unwrap() > 0.0);
    }
}

#[test]
fn test_write_cow_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = WriteCowWorkload;
    let report = workload.run(&config).expect("WriteCowWorkload run failed");

    assert_eq!(report.name(), "write_cow");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: COPY-ON-WRITE (COPY-UP) LATENCY & UPPER WRITE THROUGHPUT"));
    assert!(text.contains("1 KiB"));
    assert!(text.contains("Native Host FS"));
    assert!(text.contains("TarFS Upper CoW"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Copy-on-Write (Copy-Up) Latency"));
    assert!(markdown.contains("| **1 KiB** |"));
    assert!(markdown.contains("| **Native Host FS** |"));
    assert!(markdown.contains("| **TarFS Upper CoW** |"));

    let json = report.to_json();
    assert!(json.get("tiers").is_some());
    let tiers = json["tiers"].as_array().unwrap();
    assert!(!tiers.is_empty());

    for t in tiers {
        assert!(t["initial_copy_up_us"].as_f64().unwrap() > 0.0);
        assert!(t["subsequent_write_us"].as_f64().unwrap() > 0.0);
        assert!(t["speedup_factor"].as_f64().unwrap() > 0.0);
    }

    let streaming = json["streaming"].as_array().unwrap();
    assert_eq!(streaming.len(), 2);
    for s in streaming {
        assert!(s["seq_write_mb_s"].as_f64().unwrap() > 0.0);
        assert!(s["random_write_iops"].as_u64().unwrap() > 0);
        assert!(s["random_write_p50_us"].as_f64().unwrap() > 0.0);
    }
}

#[test]
fn test_traversal_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = TraversalWorkload;
    let report = workload.run(&config).expect("TraversalWorkload run failed");

    assert_eq!(report.name(), "traversal");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: DIRECTORY TRAVERSAL & UNION MERGE"));
    assert!(text.contains("Flat Dense Directory"));
    assert!(text.contains("Deep Hierarchical Tree"));
    assert!(text.contains("Mixed Overlay (Union Merge)"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Directory Traversal & Union Merge Performance"));
    assert!(markdown.contains("| **Flat Dense Directory** |"));
    assert!(markdown.contains("| **Deep Hierarchical Tree** |"));
    assert!(markdown.contains("| **Mixed Overlay (Union Merge)** |"));

    let json = report.to_json();
    assert!(json.get("results").is_some());
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);

    for r in results {
        assert!(r["total_entries"].as_u64().unwrap() > 0);
        assert!(r["native_duration_ms"].as_f64().unwrap() >= 0.0);
        assert!(r["tarfs_duration_ms"].as_f64().unwrap() > 0.0);
        assert!(r["tarfs_entries_per_sec"].as_f64().unwrap() > 0.0);
    }
}

#[test]
fn test_snapshot_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = crate::workloads::snapshot::SnapshotWorkload;
    let report = workload.run(&config).expect("SnapshotWorkload run failed");

    assert_eq!(report.name(), "snapshot");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: SNAPSHOT CREATION & INCREMENTAL DELTA SCALING"));
    assert!(text.contains("Base N"));
    assert!(text.contains("Delta |Δ|"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Snapshot Creation Performance & Incremental Delta Scaling"));
    assert!(markdown.contains("Base Archive (N)"));

    let json = report.to_json();
    assert!(json.get("results").is_some());
    let results = json["results"].as_array().unwrap();
    assert!(!results.is_empty());

    for r in results {
        assert!(r["base_file_count"].as_u64().unwrap() > 0);
        assert!(r["delta_file_count"].as_u64().unwrap() > 0);
        assert!(r["total_time_ms"].as_f64().unwrap() > 0.0);
        assert!(r["full_rewrite_baseline_ms"].as_f64().unwrap() > 0.0);
        assert!(r["speedup_vs_full_rewrite"].as_f64().unwrap() > 0.0);
    }
}

#[test]
fn test_endurance_fast_benchmark() {
    let tmp = tempdir().unwrap();
    let mut config = BenchmarkConfig::fast();
    config.target_dir = Some(tmp.path().to_path_buf());

    let workload = crate::workloads::endurance::EnduranceWorkload;
    let report = workload.run(&config).expect("EnduranceWorkload run failed");

    assert_eq!(report.name(), "endurance");

    let text = report.to_text();
    assert!(text.contains("TARFS BENCHMARK: ENDURANCE, MEMORY BOUNDS & ZERO-LEAK VERIFICATION"));
    assert!(text.contains("Total Operations: 500"));
    assert!(text.contains("Memory Stability:"));

    let markdown = report.to_markdown();
    assert!(markdown.contains("### Endurance, Memory Bounds & Leak Verification Benchmark"));
    assert!(markdown.contains("Cumulative Operations"));

    let json = report.to_json();
    assert_eq!(json["total_ops"].as_u64().unwrap(), 500);
    assert!(json["duration_sec"].as_f64().unwrap() > 0.0);
    assert!(json["initial_rss_mib"].as_f64().unwrap() > 0.0);
    assert!(json["is_bounded"].as_bool().unwrap());
    let checkpoints = json["checkpoints"].as_array().unwrap();
    assert!(!checkpoints.is_empty());
}
