//! Filesystem state and tree diff assertions for E2E tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Assert that `path` exists and its exact byte contents match `expected`.
pub fn assert_file_bytes(path: &Path, expected: &[u8]) {
    let actual = fs::read(path)
        .unwrap_or_else(|e| panic!("expected readable file at {}: {e}", path.display()));
    assert_eq!(
        actual,
        expected,
        "byte mismatch at {}",
        path.display()
    );
}

/// Assert that `path` exists as UTF-8 text and contains `needle`.
pub fn assert_file_text_contains(path: &Path, needle: &str) {
    let actual = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("expected UTF-8 file at {}: {e}", path.display()));
    assert!(
        actual.contains(needle),
        "expected {} to contain {:?}, got:\n{}",
        path.display(),
        needle,
        actual
    );
}

/// Snapshot all regular files and symlinks under `root` (excluding `.tarfs` and `.DS_Store`).
#[allow(dead_code)]
pub fn collect_tree_snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    collect_recursive(root, "", &mut out);
    out
}

fn collect_recursive(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".tarfs" || name == ".DS_Store" {
            continue;
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_dir() {
                collect_recursive(&path, &rel, out);
            } else if meta.file_type().is_file() {
                let data = fs::read(&path).unwrap_or_default();
                out.insert(rel, data);
            }
        }
    }
}
