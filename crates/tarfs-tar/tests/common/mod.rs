#![allow(dead_code)]
//! Shared helpers for `tarfs-tar` integration tests.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use tarfs_crypto::MasterKey;
use tarfs_tar::{ write_layer_tar, IndexedTarReader, LayerEntry, LayerIndex, NewLayerItem };
use tempfile::TempDir;

pub struct TestVault {
    pub tmp: TempDir,
    pub dir: PathBuf,
    pub mk: MasterKey,
    staging: PathBuf,
    counter: std::cell::Cell<u32>,
}

impl TestVault {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("vault");
        let staging = tmp.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        Self { tmp, dir, mk: MasterKey::generate(), staging, counter: Default::default() }
    }

    pub fn layers_dir(&self) -> PathBuf {
        self.dir.join("layers")
    }

    pub fn tar_path(&self, layer: &str) -> PathBuf {
        self.layers_dir().join(format!("{layer}.tar"))
    }

    pub fn idx_path(&self, layer: &str) -> PathBuf {
        self.layers_dir().join(format!("{layer}.idx.enc"))
    }

    pub fn reader(&self) -> IndexedTarReader {
        IndexedTarReader::new(self.dir.clone(), self.mk.clone(), 64)
    }

    pub fn new_file(&self, path: &str, data: &[u8]) -> NewLayerItem {
        let n = self.counter.get();
        self.counter.set(n + 1);
        let src = self.staging.join(format!("src_{n}"));
        fs::write(&src, data).unwrap();
        NewLayerItem::NewFile {
            path: path.to_string(),
            mode: 0o640,
            uid: 501,
            gid: 20,
            mtime_sec: 1_700_000_000,
            source_path: src,
            xattrs: HashMap::new(),
        }
    }

    pub fn dir_item(&self, path: &str) -> NewLayerItem {
        NewLayerItem::Directory {
            path: path.to_string(),
            mode: 0o755,
            uid: 501,
            gid: 20,
            mtime_sec: 1_700_000_000,
            xattrs: HashMap::new(),
        }
    }

    pub fn whiteout(&self, path: &str) -> NewLayerItem {
        NewLayerItem::Whiteout { path: path.to_string(), mtime_sec: 1_700_000_100 }
    }

    pub fn write(&self, layer: &str, parents: &[&str], items: Vec<NewLayerItem>) -> LayerIndex {
        write_layer_tar(
            &self.dir,
            &self.mk,
            layer,
            parents.iter().map(|p| p.to_string()).collect(),
            "main",
            "test",
            "2026-11-08T00:00:00Z",
            items,
        )
        .unwrap()
    }
}

/// Deterministic pseudo-random bytes (xorshift64*).
pub fn gen(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545F4914F6CDD1D) >> 56) as u8
        })
        .collect()
}

pub fn find<'a>(idx: &'a LayerIndex, path: &str) -> &'a LayerEntry {
    idx.entries.iter().find(|e| e.path == path).unwrap_or_else(|| panic!("no entry {path}"))
}
