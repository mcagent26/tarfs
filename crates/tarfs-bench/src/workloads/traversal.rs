//! Directory traversal (`readdir` / `scandir`) benchmark (`traversal`).
//!
//! Evaluates directory enumeration and union merging across three key topologies:
//! 1. Flat Dense Directory: thousands of files in a single directory.
//! 2. Deep Hierarchical Tree: recursive traversal down a multi-level directory tree.
//! 3. Mixed Overlay Directory: lower tar archive + upper CoW additions + modifications + whiteout tombstones.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Instant;
use tarfs_vfs::VaultManager;

use crate::config::{BenchmarkConfig, Preset};
use crate::harness::MachineInfo;
use crate::workloads::{Workload, WorkloadReport};

/// Performance results for a directory traversal topology.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraversalTopologyResult {
    pub topology_name: String,
    pub total_entries: usize,
    pub native_duration_ms: f64,
    pub native_entries_per_sec: f64,
    pub tarfs_duration_ms: f64,
    pub tarfs_entries_per_sec: f64,
    pub overhead_ratio: f64,
}

/// Full aggregated report for directory traversal benchmarks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraversalReport {
    pub machine: MachineInfo,
    pub results: Vec<TraversalTopologyResult>,
}

impl WorkloadReport for TraversalReport {
    fn name(&self) -> &str {
        "traversal"
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("\n====================================================================================================\n");
        out.push_str(" TARFS BENCHMARK: DIRECTORY TRAVERSAL & UNION MERGE (READDIR / SCANDIR)\n");
        out.push_str("====================================================================================================\n");
        out.push_str(&format!(
            "Machine: OS={}, Arch={}, CPUs={}\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        out.push_str(&format!(
            "{:<24} | {:<10} | {:<18} | {:<18} | {:<10}\n",
            "Topology", "Entries", "Native APFS", "TarFS Union", "Overhead"
        ));
        out.push_str("----------------------------------------------------------------------------------------------------\n");
        for r in &self.results {
            out.push_str(&format!(
                "{:<24} | {:>10} | {:>9.1} ms ({:>6.0}/s) | {:>9.1} ms ({:>6.0}/s) | {:>8.2}x\n",
                r.topology_name,
                r.total_entries,
                r.native_duration_ms,
                r.native_entries_per_sec,
                r.tarfs_duration_ms,
                r.tarfs_entries_per_sec,
                r.overhead_ratio
            ));
        }
        out.push_str("====================================================================================================\n");
        out
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Directory Traversal & Union Merge Performance\n\n");
        out.push_str(&format!(
            "**Environment**: OS `{}`, Arch `{}`, {} Logical Cores\n\n",
            self.machine.os, self.machine.arch, self.machine.cpu_count
        ));
        out.push_str("| Topology | Entries | Native APFS Duration | TarFS Union Duration | Native Rate | TarFS Rate | TarFS Overhead |\n");
        out.push_str("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n");
        for r in &self.results {
            out.push_str(&format!(
                "| **{}** | {} | {:.1} ms | {:.1} ms | {:.0} ent/s | {:.0} ent/s | {:.2}x |\n",
                r.topology_name,
                r.total_entries,
                r.native_duration_ms,
                r.tarfs_duration_ms,
                r.native_entries_per_sec,
                r.tarfs_entries_per_sec,
                r.overhead_ratio
            ));
        }
        out.push('\n');
        out
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

pub struct TraversalWorkload;

impl Workload for TraversalWorkload {
    fn name(&self) -> &'static str {
        "traversal"
    }

    fn description(&self) -> &'static str {
        "Directory readdir/scandir across flat, deep hierarchical, and mixed union directories"
    }

    fn run(&self, config: &BenchmarkConfig) -> Result<Box<dyn WorkloadReport>> {
        let scratch_dir = tempfile::tempdir().context("Failed creating tempdir for traversal")?;
        let vault_dir = scratch_dir.path().join("vault");
        let cache_dir = scratch_dir.path().join("cache");
        let native_dir = scratch_dir.path().join("native");
        fs::create_dir_all(&native_dir)?;

        let (flat_count, deep_levels, deep_per_level, mixed_lower, mixed_mod, mixed_new, mixed_del) = match config.preset {
            Preset::Fast => (200, 4, 25, 100, 25, 25, 15),
            Preset::Standard => (5000, 8, 250, 2500, 1000, 1000, 500),
            Preset::Stress => (10000, 10, 1000, 5000, 2500, 2500, 1000),
        };

        let mut results = Vec::new();

        // =========================================================================
        // Topology 1: Flat Dense Directory
        // =========================================================================
        {
            let flat_native = native_dir.join("flat_dir");
            fs::create_dir_all(&flat_native)?;
            let mut flat_files = Vec::with_capacity(flat_count);

            for i in 0..flat_count {
                let name = format!("entry_{i:06}.txt");
                let full = flat_native.join(&name);
                fs::write(&full, b"small payload")?;
                flat_files.push((format!("flat_dir/{name}"), full));
            }

            let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None)?;
            let view = mgr.open_view("main")?;
            let ingest_refs: Vec<(&str, &Path)> = flat_files.iter().map(|(rel, p)| (rel.as_str(), p.as_path())).collect();
            view.ingest_files_from_disk(&ingest_refs)?;
            view.snapshot("commit flat dense directory", false)?;

            // Benchmark Native APFS
            let t_nat_start = Instant::now();
            let mut native_count = 0;
            for entry in fs::read_dir(&flat_native)? {
                let _ = entry?;
                native_count += 1;
            }
            let nat_dur = t_nat_start.elapsed();

            // Benchmark TarFS readdir
            let t_tarfs_start = Instant::now();
            let tarfs_entries = view.readdir("flat_dir")?;
            let tarfs_dur = t_tarfs_start.elapsed();
            assert_eq!(tarfs_entries.len(), flat_count);

            let nat_ms = nat_dur.as_secs_f64() * 1000.0;
            let tarfs_ms = tarfs_dur.as_secs_f64() * 1000.0;
            results.push(TraversalTopologyResult {
                topology_name: "Flat Dense Directory".to_string(),
                total_entries: flat_count,
                native_duration_ms: nat_ms,
                native_entries_per_sec: native_count as f64 / nat_dur.as_secs_f64(),
                tarfs_duration_ms: tarfs_ms,
                tarfs_entries_per_sec: tarfs_entries.len() as f64 / tarfs_dur.as_secs_f64(),
                overhead_ratio: if nat_ms > 0.0 { tarfs_ms / nat_ms } else { 1.0 },
            });
        }

        // =========================================================================
        // Topology 2: Deep Hierarchical Tree (Recursive Tree Walk)
        // =========================================================================
        {
            let tree_native = native_dir.join("tree_dir");
            let mut tree_files = Vec::new();
            let mut curr_dir = tree_native.clone();
            let mut curr_rel = "tree_dir".to_string();

            for lvl in 0..deep_levels {
                curr_dir = curr_dir.join(format!("level_{lvl:02}"));
                curr_rel = format!("{curr_rel}/level_{lvl:02}");
                fs::create_dir_all(&curr_dir)?;

                for i in 0..deep_per_level {
                    let name = format!("leaf_{i:04}.txt");
                    let full = curr_dir.join(&name);
                    fs::write(&full, b"leaf data")?;
                    tree_files.push((format!("{curr_rel}/{name}"), full));
                }
            }

            let total_tree_entries = tree_files.len();
            let mgr = VaultManager::init_vault(
                scratch_dir.path().join("vault_tree"),
                scratch_dir.path().join("cache_tree"),
                "pass",
                None,
            )?;
            let view = mgr.open_view("main")?;
            let ingest_refs: Vec<(&str, &Path)> = tree_files.iter().map(|(rel, p)| (rel.as_str(), p.as_path())).collect();
            view.ingest_files_from_disk(&ingest_refs)?;
            view.snapshot("commit deep tree", false)?;

            // Native recursive walk
            fn walk_native(dir: &Path) -> usize {
                let mut count = 0;
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        count += 1;
                        if entry.path().is_dir() {
                            count += walk_native(&entry.path());
                        }
                    }
                }
                count
            }

            let t_nat_start = Instant::now();
            let native_walked = walk_native(&tree_native);
            let nat_dur = t_nat_start.elapsed();

            // TarFS recursive walk
            fn walk_tarfs(view: &tarfs_vfs::TarFsView, rel_dir: &str) -> usize {
                let mut count = 0;
                if let Ok(entries) = view.readdir(rel_dir) {
                    for e in entries {
                        count += 1;
                        if e.kind == tarfs_tar::EntryKind::Directory {
                            count += walk_tarfs(view, &e.path);
                        }
                    }
                }
                count
            }

            let t_tarfs_start = Instant::now();
            let tarfs_walked = walk_tarfs(&view, "tree_dir");
            let tarfs_dur = t_tarfs_start.elapsed();

            let nat_ms = nat_dur.as_secs_f64() * 1000.0;
            let tarfs_ms = tarfs_dur.as_secs_f64() * 1000.0;
            results.push(TraversalTopologyResult {
                topology_name: "Deep Hierarchical Tree".to_string(),
                total_entries: total_tree_entries,
                native_duration_ms: nat_ms,
                native_entries_per_sec: native_walked as f64 / nat_dur.as_secs_f64(),
                tarfs_duration_ms: tarfs_ms,
                tarfs_entries_per_sec: tarfs_walked as f64 / tarfs_dur.as_secs_f64(),
                overhead_ratio: if nat_ms > 0.0 { tarfs_ms / nat_ms } else { 1.0 },
            });
        }

        // =========================================================================
        // Topology 3: Mixed Overlay Directory (Lower Tar + Upper CoW + Whiteouts)
        // =========================================================================
        {
            let mixed_native = native_dir.join("mixed_dir");
            fs::create_dir_all(&mixed_native)?;

            let mut lower_files = Vec::with_capacity(mixed_lower);
            for i in 0..mixed_lower {
                let name = format!("mixed_{i:05}.cfg");
                let full = mixed_native.join(&name);
                fs::write(&full, b"clean lower file payload")?;
                lower_files.push((format!("mixed_dir/{name}"), full));
            }

            let mgr = VaultManager::init_vault(
                scratch_dir.path().join("vault_mixed"),
                scratch_dir.path().join("cache_mixed"),
                "pass",
                None,
            )?;
            let view = mgr.open_view("main")?;
            let ingest_refs: Vec<(&str, &Path)> = lower_files.iter().map(|(rel, p)| (rel.as_str(), p.as_path())).collect();
            view.ingest_files_from_disk(&ingest_refs)?;
            view.snapshot("commit base mixed lower directory", false)?;

            // Apply modifications in upper layer
            for i in 0..mixed_mod {
                let rel = format!("mixed_dir/mixed_{i:05}.cfg");
                view.write(&rel, 0, b"MODIFIED_UPPER_PAYLOAD")?;
            }

            // Apply newly added files in upper layer
            for i in 0..mixed_new {
                let rel = format!("mixed_dir/new_file_{i:05}.cfg");
                view.write_full_file(&rel, b"NEW_STAGED_FILE_PAYLOAD")?;
            }

            // Apply whiteout deletions
            for i in mixed_mod..(mixed_mod + mixed_del) {
                let rel = format!("mixed_dir/mixed_{i:05}.cfg");
                view.unlink(&rel)?;
            }

            let expected_visible = mixed_lower - mixed_del + mixed_new;

            // Equivalent Native Mirror Directory on host disk
            let mirror_native = native_dir.join("mirror_mixed");
            fs::create_dir_all(&mirror_native)?;
            for i in 0..expected_visible {
                let p = mirror_native.join(format!("entry_{i:05}.cfg"));
                fs::write(&p, b"mirror")?;
            }

            // Benchmark Native APFS
            let t_nat_start = Instant::now();
            let mut native_count = 0;
            for entry in fs::read_dir(&mirror_native)? {
                let _ = entry?;
                native_count += 1;
            }
            let nat_dur = t_nat_start.elapsed();

            // Benchmark TarFS union readdir
            let t_tarfs_start = Instant::now();
            let tarfs_entries = view.readdir("mixed_dir")?;
            let tarfs_dur = t_tarfs_start.elapsed();
            assert_eq!(tarfs_entries.len(), expected_visible);

            let nat_ms = nat_dur.as_secs_f64() * 1000.0;
            let tarfs_ms = tarfs_dur.as_secs_f64() * 1000.0;
            results.push(TraversalTopologyResult {
                topology_name: "Mixed Overlay (Union Merge)".to_string(),
                total_entries: expected_visible,
                native_duration_ms: nat_ms,
                native_entries_per_sec: native_count as f64 / nat_dur.as_secs_f64(),
                tarfs_duration_ms: tarfs_ms,
                tarfs_entries_per_sec: tarfs_entries.len() as f64 / tarfs_dur.as_secs_f64(),
                overhead_ratio: if nat_ms > 0.0 { tarfs_ms / nat_ms } else { 1.0 },
            });
        }

        Ok(Box::new(TraversalReport {
            machine: MachineInfo::default(),
            results,
        }))
    }
}
