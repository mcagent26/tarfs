//! Deterministic corpus generation for reproducible filesystem benchmarking.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Metadata for a generated corpus item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusItem {
    pub rel_path: String,
    pub size: usize,
    pub seed: u64,
}

/// Aggregated statistics of the corpus dataset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CorpusStats {
    pub total_files: usize,
    pub total_bytes: u64,
    pub min_bytes: u64,
    pub p50_bytes: u64,
    pub p90_bytes: u64,
    pub p99_bytes: u64,
    pub max_bytes: u64,
}

/// Generates a deterministic corpus of files with realistic size distributions:
/// - 40% small files (< 4 KiB: config, metadata, source headers)
/// - 40% medium files (4 KiB - 64 KiB: single chunk boundary)
/// - 15% multi-chunk files (64 KiB - 1 MiB: compiled objects, documents)
/// - 5% large streaming files (1 MiB - 4 MiB: multimedia, archives)
///
/// If `compact_sizes` is true (e.g. for fast unit testing), file sizes are scaled down to keep I/O under 50 ms.
pub fn generate_deterministic_corpus(
    count: usize,
    base_dir: &Path,
    compact_sizes: bool,
) -> Result<(Vec<CorpusItem>, CorpusStats)> {
    let mut items = Vec::with_capacity(count);
    let mut sizes = Vec::with_capacity(count);
    let mut total_bytes: u64 = 0;

    for i in 0..count {
        // Deterministic linear congruential generator (LCG) with fixed initial seed
        let seed = (i as u64)
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);

        let bucket = (seed >> 16) % 100;
        let size = if compact_sizes {
            // Fast/compact mode: small byte footprints (32 B to 2 KiB)
            if bucket < 40 {
                32 + ((seed % 256) as usize)
            } else if bucket < 80 {
                256 + ((seed % 768) as usize)
            } else {
                1024 + ((seed % 1024) as usize)
            }
        } else {
            // Standard/stress mode: realistic distribution
            if bucket < 40 {
                // Small: 128 B .. 4 KiB
                128 + ((seed % (4096 - 128)) as usize)
            } else if bucket < 80 {
                // Medium: 4 KiB .. 64 KiB
                4096 + ((seed % (64 * 1024 - 4096)) as usize)
            } else if bucket < 95 {
                // Multi-chunk: 64 KiB .. 1 MiB
                64 * 1024 + ((seed % (1024 * 1024 - 64 * 1024)) as usize)
            } else {
                // Large: 1 MiB .. 4 MiB
                1024 * 1024 + ((seed % (3 * 1024 * 1024)) as usize)
            }
        };

        // Distribute files across directories (100 folders) to reflect realistic deep paths
        let dir_id = (seed >> 8) % 100;
        let rel_path = format!("dir_{dir_id:03}/file_{i:06}.dat");

        let full_path = base_dir.join(&rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create parent dir {:?}", parent))?;
        }

        // Fill file with deterministic repeatable pattern
        let mut f = fs::File::create(&full_path)
            .with_context(|| format!("Failed to create corpus file {:?}", full_path))?;
        
        // Write repeatable chunked bytes
        let mut remaining = size;
        let chunk_pattern = seed.to_le_bytes();
        let mut buffer = [0u8; 4096];
        for (idx, b) in buffer.iter_mut().enumerate() {
            *b = chunk_pattern[idx % chunk_pattern.len()] ^ (idx as u8);
        }

        while remaining > 0 {
            let write_len = remaining.min(buffer.len());
            f.write_all(&buffer[..write_len])?;
            remaining -= write_len;
        }
        f.flush()?;

        total_bytes += size as u64;
        sizes.push(size as u64);
        items.push(CorpusItem {
            rel_path,
            size,
            seed,
        });
    }

    sizes.sort_unstable();
    let stats = if count > 0 {
        CorpusStats {
            total_files: count,
            total_bytes,
            min_bytes: sizes[0],
            p50_bytes: sizes[count / 2],
            p90_bytes: sizes[(count * 90) / 100],
            p99_bytes: sizes[(count * 99) / 100],
            max_bytes: sizes[count - 1],
        }
    } else {
        CorpusStats::default()
    };

    Ok((items, stats))
}
