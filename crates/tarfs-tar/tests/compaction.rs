//! Zero-re-encryption compaction invariants and layer retention planning.
#![allow(clippy::disallowed_methods)]

mod common;

use common::*;
use std::collections::HashSet;
use std::fs;
use std::io::{ Read, Seek, SeekFrom };
use tar::Archive;
use tarfs_crypto::CHUNK_PLAINTEXT_SIZE as CHUNK;
use tarfs_tar::{
    compact_layers_zero_reencrypt, plan_layer_retention, rebuild_index_from_tar, LayerDag,
    LayerEntry, NewLayerItem, ViewHead,
};

fn raw(v: &TestVault, e: &LayerEntry) -> Vec<u8> {
    let mut f = fs::File::open(v.tar_path(&e.blob_layer_id)).unwrap();
    f.seek(SeekFrom::Start(e.tar_offset)).unwrap();
    let mut buf = vec![0; e.tar_length as usize];
    f.read_exact(&mut buf).unwrap();
    buf
}

fn blob_names(v: &TestVault, layer: &str) -> Vec<String> {
    let bytes = fs::read(v.tar_path(layer)).unwrap();
    Archive::new(&bytes[..])
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("blobs/"))
        .collect()
}

fn set_head(v: &TestVault, view: &str, layer: &str) {
    ViewHead { view_name: view.into(), head_layer_id: Some(layer.into()), parent_heads: Vec::new(), generation: 1, updated_at: "2026-11-08T00:00:00Z".into() }
        .save(&v.dir, &v.mk)
        .unwrap();
}

/// L1 base -> L2 overwrite+delete -> L3 rename+copy (cross-layer references).
fn history(v: &TestVault) -> (Vec<u8>, Vec<u8>) {
    let big = gen(5, 2 * CHUNK + 99);
    let l1 = v.write("L1", &[], vec![
        v.dir_item("d"),
        v.new_file("d/a.txt", b"a-v1"),
        v.new_file("d/dead.txt", &gen(6, 70_000)),
        v.new_file("big.bin", &big),
        v.new_file("empty", b""),
    ]);
    let a2 = gen(7, CHUNK + 1);
    v.write("L2", &["L1"], vec![v.new_file("d/a.txt", &a2), v.whiteout("d/dead.txt")]);
    let big_entry = find(&l1, "big.bin").clone();
    let mut moved = big_entry.clone();
    moved.path = "moved/big.bin".into();
    let mut copy = big_entry;
    copy.path = "copy.bin".into();
    v.write("L3", &["L2"], vec![
        NewLayerItem::ExistingBlobFile { entry: moved },
        NewLayerItem::ExistingBlobFile { entry: copy },
        v.whiteout("big.bin"),
    ]);
    (big, a2)
}

#[test]
fn compaction_copies_live_encrypted_bytes_verbatim_and_drops_dead_blobs() {
    let v = TestVault::new();
    let (big, a2) = history(&v);
    let dag = LayerDag::load_reachable(&v.dir, &v.mk, &["L3".into()]).unwrap();
    let tree = dag.materialize_tree(Some("L3")).unwrap();
    let live: Vec<LayerEntry> = tree.values().cloned().collect();
    let old_files = ["L1", "L2", "L3"].map(|l| fs::read(v.tar_path(l)).unwrap());
    let old_idx = ["L1", "L2", "L3"].map(|l| fs::read(v.idx_path(l)).unwrap());

    let out = compact_layers_zero_reencrypt(&v.dir, &v.mk, "C1", "main", "2026-11-08T00:00:00Z", live.clone()).unwrap();
    assert!(out.parents.is_empty());
    assert_eq!(out.entries.len(), tree.len());

    // Live payloads: byte-identical ciphertext, same FileId, new location in C1.
    let r = v.reader();
    for e in &out.entries {
        let old = &tree[&e.path];
        assert_eq!(e.blob_layer_id, "C1");
        assert_eq!((e.file_id, &e.blake3_hex, e.size, e.mode), (old.file_id, &old.blake3_hex, old.size, old.mode));
        if old.kind == tarfs_tar::EntryKind::File {
            assert_eq!(raw(&v, e), raw(&v, old), "ciphertext of {} unchanged", e.path);
            assert_eq!(e.tar_offset % 512, 0);
            let plain = r.read_full_file(e).unwrap();
            assert_eq!(blake3::hash(&plain).to_hex().to_string(), e.blake3_hex);
        }
    }
    let content = |p: &str| r.read_full_file(out.entries.iter().find(|e| e.path == p).unwrap()).unwrap();
    assert_eq!(content("d/a.txt"), a2);
    assert_eq!(content("moved/big.bin"), big);
    assert_eq!(content("copy.bin"), big);
    assert!(content("empty").is_empty());

    // Dead blobs (a-v1, dead.txt) are gone; shared blob copied exactly once.
    let names: HashSet<String> = blob_names(&v, "C1").into_iter().collect();
    let live_blobs: HashSet<String> = out.entries.iter()
        .filter(|e| e.kind == tarfs_tar::EntryKind::File)
        .map(|e| format!("blobs/{}.enc", hex::encode(e.file_id))).collect();
    assert_eq!(names, live_blobs);
    assert_eq!(blob_names(&v, "C1").len(), names.len(), "no duplicate blob entries");
    assert_eq!(names.len(), 3, "a.txt, big (shared by 2 paths), empty");
    let l1_names: HashSet<String> = blob_names(&v, "L1").into_iter().collect();
    assert!(l1_names.len() > names.len() - 1);
    assert!(fs::metadata(v.tar_path("C1")).unwrap().len() < old_files.iter().map(|f| f.len() as u64).sum::<u64>());

    // Source layers are untouched, and the compacted index is recoverable from its tar alone.
    for (i, l) in ["L1", "L2", "L3"].iter().enumerate() {
        assert_eq!(fs::read(v.tar_path(l)).unwrap(), old_files[i]);
        assert_eq!(fs::read(v.idx_path(l)).unwrap(), old_idx[i]);
    }
    fs::remove_file(v.idx_path("C1")).unwrap();
    assert_eq!(rebuild_index_from_tar(&v.dir, &v.mk, "C1").unwrap().entries, out.entries);

    // Flattening the compacted layer equals the pre-compaction tree.
    let cdag = LayerDag::load_reachable(&v.dir, &v.mk, &["C1".into()]).unwrap();
    let ctree = cdag.materialize_tree(Some("C1")).unwrap();
    assert_eq!(ctree.keys().collect::<HashSet<_>>(), tree.keys().collect::<HashSet<_>>());
}

#[test]
fn compaction_of_merge_ancestry_preserves_the_merged_tree() {
    let v = TestVault::new();
    v.write("L1", &[], vec![v.new_file("shared", b"s"), v.new_file("a", b"a1")]);
    v.write("A", &["L1"], vec![v.new_file("a", b"a2"), v.new_file("only_a", b"oa")]);
    v.write("B", &["L1"], vec![v.new_file("only_b", b"ob"), v.whiteout("shared")]);
    v.write("M", &["A", "B"], vec![v.new_file("merged", b"m")]);
    let dag = LayerDag::load_reachable(&v.dir, &v.mk, &["M".into()]).unwrap();
    let tree = dag.materialize_tree(Some("M")).unwrap();
    let out = compact_layers_zero_reencrypt(&v.dir, &v.mk, "C1", "main", "2026-11-08T00:00:00Z", tree.values().cloned().collect()).unwrap();
    let r = v.reader();
    let got: std::collections::BTreeMap<_, _> =
        out.entries.iter().map(|e| (e.path.clone(), r.read_full_file(e).unwrap())).collect();
    let want: std::collections::BTreeMap<_, _> =
        tree.iter().map(|(p, e)| (p.clone(), r.read_full_file(e).unwrap())).collect();
    assert_eq!(got, want);
    assert!(!got.contains_key("shared"));
    assert_eq!(got["a"], b"a2");
}

#[test]
fn compaction_failures_are_atomic_and_non_destructive() {
    let v = TestVault::new();
    history(&v);
    let dag = LayerDag::load_reachable(&v.dir, &v.mk, &["L3".into()]).unwrap();
    let live: Vec<LayerEntry> = dag.materialize_tree(Some("L3")).unwrap().into_values().collect();
    let before: Vec<_> = fs::read_dir(v.layers_dir()).unwrap().map(|e| e.unwrap().file_name()).collect();
    let target = |e: &mut Vec<LayerEntry>| e.iter_mut().find(|e| e.path == "d/a.txt").unwrap().clone();
    let run = |entries: Vec<LayerEntry>| compact_layers_zero_reencrypt(&v.dir, &v.mk, "C1", "main", "2026-11-08T00:00:00Z", entries);

    let mut cases: Vec<Vec<LayerEntry>> = Vec::new();
    for f in [
        (|e: &mut LayerEntry| e.tar_offset += 512) as fn(&mut LayerEntry),
        |e| e.tar_offset = 1 << 40,
        |e| e.tar_length += 1,
        |e| e.file_id = [3; 16],
        |e| e.blob_layer_id = "ghost".into(),
        |e| e.blob_layer_id = "../L1".into(),
        |e| e.path = "../x".into(),
    ] {
        let mut l = live.clone();
        let mut t = target(&mut l);
        f(&mut t);
        let i = l.iter().position(|e| e.path == "d/a.txt").unwrap();
        l[i] = t;
        cases.push(l);
    }
    let mut dup = live.clone();
    dup.push(live[0].clone());
    cases.push(dup);
    for c in cases {
        assert!(run(c).is_err());
        let after: Vec<_> = fs::read_dir(v.layers_dir()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(after.len(), before.len(), "no staged/partial output: {after:?}");
        assert!(!v.tar_path("C1").exists() && !v.idx_path("C1").exists());
    }
    assert!(compact_layers_zero_reencrypt(&v.dir, &v.mk, "L1", "main", "2026-11-08T00:00:00Z", live.clone()).is_err(), "never overwrite a layer");
    assert!(compact_layers_zero_reencrypt(&v.dir, &v.mk, "../C", "main", "2026-11-08T00:00:00Z", live.clone()).is_err());
    assert!(compact_layers_zero_reencrypt(&v.dir, &v.mk, "C1", "invalid view!", "2026-11-08T00:00:00Z", live.clone()).is_err());
    assert!(compact_layers_zero_reencrypt(&v.dir, &v.mk, "C1", "main", "bad-date", live.clone()).is_err());
    // Truncated source layer is detected (not copied as short data).
    let l1 = fs::read(v.tar_path("L1")).unwrap();
    fs::write(v.tar_path("L1"), &l1[..l1.len() / 3]).unwrap();
    assert!(run(live).is_err());
    assert!(!v.tar_path("C1").exists());
}

#[test]
fn retention_keeps_layers_referenced_by_any_branch() {
    let v = TestVault::new();
    history(&v);
    v.write("L2_laptop", &["L1"], vec![v.new_file("laptop.txt", b"l")]);
    set_head(&v, "main", "L3");
    set_head(&v, "laptop", "L2_laptop");

    let plan = plan_layer_retention(&v.dir, &v.mk, &[]).unwrap();
    assert_eq!(plan.retained.iter().cloned().collect::<Vec<_>>(), ["L1", "L2", "L2_laptop", "L3"]);
    assert!(plan.unreferenced.is_empty());

    // Compact main; the old main-only layers become unreferenced, the laptop branch keeps L1.
    let dag = LayerDag::load_reachable(&v.dir, &v.mk, &["L3".into()]).unwrap();
    let live = dag.materialize_tree(Some("L3")).unwrap().into_values().collect();
    compact_layers_zero_reencrypt(&v.dir, &v.mk, "C1", "main", "2026-11-08T00:00:00Z", live).unwrap();
    set_head(&v, "main", "C1");
    let plan = plan_layer_retention(&v.dir, &v.mk, &[]).unwrap();
    assert_eq!(plan.retained.iter().cloned().collect::<Vec<_>>(), ["C1", "L1", "L2_laptop"]);
    assert_eq!(plan.unreferenced.iter().cloned().collect::<Vec<_>>(), ["L2", "L3"]);
    // A pinned extra head (e.g. an in-flight merge source) is retained too.
    let plan = plan_layer_retention(&v.dir, &v.mk, &["L3".into()]).unwrap();
    assert!(plan.unreferenced.is_empty());

    // Retention honours cross-layer blob references that are not DAG ancestors.
    let x = v.write("X", &[], vec![v.new_file("xfile", b"x-data")]);
    let borrowed = find(&x, "xfile").clone();
    v.write("Y", &["L2_laptop"], vec![NewLayerItem::ExistingBlobFile { entry: borrowed }]);
    set_head(&v, "laptop", "Y");
    let plan = plan_layer_retention(&v.dir, &v.mk, &[]).unwrap();
    assert!(plan.retained.contains("X") && !plan.unreferenced.contains("X"));

    // A referenced blob layer that has vanished is an error, not a silent plan.
    fs::remove_file(v.tar_path("X")).unwrap();
    assert!(plan_layer_retention(&v.dir, &v.mk, &[]).is_err());
}
