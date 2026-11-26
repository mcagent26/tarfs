//! Unit tests for `tarfs-tar`.

use crate::*;
use std::collections::HashMap;
use std::fs;
use tarfs_crypto::MasterKey;

#[test]
fn test_tar_layer_roundtrip_random_seek_and_disaster_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let staging_dir = tmp.path().join("staging");
    fs::create_dir_all(&staging_dir).unwrap();

    let mk = MasterKey::generate();

    let big_file_path = staging_dir.join("big.bin");
    let big_data: Vec<u8> = (0..(150 * 1024)).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
    fs::write(&big_file_path, &big_data).unwrap();

    let small_file_path = staging_dir.join("hello.txt");
    fs::write(&small_file_path, b"Hello from Layer 1!").unwrap();

    let idx1 = write_layer_tar(
        &vault_dir,
        &mk,
        "layer_0001",
        vec![],
        "main",
        "Initial snapshot",
        "2026-11-07T10:00:00Z",
        vec![
            NewLayerItem::Directory {
                path: "docs".to_string(),
                mode: 0o755,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                xattrs: HashMap::new(),
            },
            NewLayerItem::NewFile {
                path: "docs/big.bin".to_string(),
                mode: 0o644,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                source_path: big_file_path,
                xattrs: HashMap::new(),
            },
            NewLayerItem::NewFile {
                path: "hello.txt".to_string(),
                mode: 0o644,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                source_path: small_file_path,
                xattrs: HashMap::new(),
            },
        ],
    )
    .unwrap();

    assert_eq!(idx1.entries.len(), 3);

    let reader = IndexedTarReader::new(vault_dir.clone(), mk.clone(), 64);
    let big_entry = idx1
        .entries
        .iter()
        .find(|e| e.path == "docs/big.bin")
        .unwrap();

    let slice = reader.read_at(big_entry, 65500, 500).unwrap();
    assert_eq!(&slice[..], &big_data[65500..66000]);

    let idx_file = vault_dir.join("layers").join("layer_0001.idx.enc");
    fs::remove_file(&idx_file).unwrap();
    assert!(!idx_file.exists());

    let recovered = rebuild_index_from_tar(&vault_dir, &mk, "layer_0001").unwrap();
    assert!(idx_file.exists());
    assert_eq!(recovered.entries, idx1.entries);
}

#[test]
fn test_zero_reencryption_compaction_and_dag_lca() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let staging_dir = tmp.path().join("staging");
    fs::create_dir_all(&staging_dir).unwrap();
    let mk = MasterKey::generate();

    let f1 = staging_dir.join("f1.txt");
    let f2 = staging_dir.join("f2.txt");
    fs::write(&f1, b"File 1 original payload").unwrap();
    fs::write(&f2, b"File 2 payload to be deleted").unwrap();

    write_layer_tar(
        &vault_dir,
        &mk,
        "L1",
        vec![],
        "main",
        "Base",
        "2026-11-07T10:00:00Z",
        vec![
            NewLayerItem::NewFile {
                path: "f1.txt".to_string(),
                mode: 0o644,
                uid: 501,
                gid: 20,
                mtime_sec: 100,
                source_path: f1.clone(),
                xattrs: HashMap::new(),
            },
            NewLayerItem::NewFile {
                path: "f2.txt".to_string(),
                mode: 0o644,
                uid: 501,
                gid: 20,
                mtime_sec: 100,
                source_path: f2.clone(),
                xattrs: HashMap::new(),
            },
        ],
    )
    .unwrap();

    write_layer_tar(
        &vault_dir,
        &mk,
        "L2_main",
        vec!["L1".to_string()],
        "main",
        "Delete f2",
        "2026-11-07T11:00:00Z",
        vec![NewLayerItem::Whiteout {
            path: "f2.txt".to_string(),
            mtime_sec: 200,
        }],
    )
    .unwrap();

    write_layer_tar(
        &vault_dir,
        &mk,
        "L2_laptop",
        vec!["L1".to_string()],
        "laptop",
        "Laptop edit",
        "2026-11-07T11:05:00Z",
        vec![],
    )
    .unwrap();

    let dag = LayerDag::load_reachable(
        &vault_dir,
        &mk,
        &["L2_main".to_string(), "L2_laptop".to_string()],
    )
    .unwrap();

    assert_eq!(
        dag.find_lca(Some("L2_main"), Some("L2_laptop")),
        Some("L1".to_string())
    );

    let tree_main = dag.materialize_tree(Some("L2_main")).unwrap();
    assert!(tree_main.contains_key("f1.txt"));
    assert!(!tree_main.contains_key("f2.txt"));

    let live: Vec<LayerEntry> = tree_main.into_values().collect();
    let compacted = compact_layers_zero_reencrypt(
        &vault_dir,
        &mk,
        "L3_compact",
        "main",
        "2026-11-07T12:00:00Z",
        live,
    )
    .unwrap();

    assert_eq!(compacted.entries.len(), 1);
    let reader = IndexedTarReader::new(vault_dir.clone(), mk.clone(), 16);
    let content = reader.read_full_file(&compacted.entries[0]).unwrap();
    assert_eq!(content, b"File 1 original payload");

    let head = ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("L3_compact".to_string()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-07T12:00:00Z".to_string(),
    };
    head.save(&vault_dir, &mk).unwrap();
    let views = ViewHead::list_views(&vault_dir, &mk).unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].head_layer_id.as_deref(), Some("L3_compact"));

    let mut comp_db = CompositeIndexDb::open(&tmp.path().join("composite.db")).unwrap();
    let mut map = HashMap::new();
    map.insert("f1.txt".to_string(), compacted.entries[0].clone());
    comp_db.rebuild_from_tree(&map).unwrap();
    assert!(comp_db.get_entry("f1.txt").unwrap().is_some());
    assert_eq!(comp_db.list_children("").unwrap().len(), 1);
}

#[test]
fn test_fd_pools_are_bounded_lru() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&vault_dir).unwrap();
    fs::create_dir_all(&src_dir).unwrap();

    let mk = MasterKey::generate();
    let cache = LayerCache::new(cache_dir).unwrap();
    let reader = IndexedTarReader::new(vault_dir.clone(), mk.clone(), 64);

    let layer_count = 75;
    let mut entries = Vec::with_capacity(layer_count);

    for i in 0..layer_count {
        let layer_id = format!("L_{i:03}");
        let payload = format!("payload-{i:03}");
        let src_file = src_dir.join(format!("f_{i:03}.txt"));
        fs::write(&src_file, payload.as_bytes()).unwrap();

        let idx = write_layer_tar(
            &vault_dir,
            &mk,
            &layer_id,
            Vec::new(),
            "main",
            "bounded fd test",
            "2026-11-12T00:00:00Z",
            vec![NewLayerItem::NewFile {
                path: format!("f_{i:03}.txt"),
                mode: 0o644,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                source_path: src_file,
                xattrs: HashMap::new(),
            }],
        )
        .unwrap();

        let tar_bytes = fs::read(vault_dir.join("layers").join(format!("{layer_id}.tar"))).unwrap();
        cache.write_range(&layer_id, 0, &tar_bytes).unwrap();
        entries.push((layer_id, idx.entries[0].clone(), payload));
    }

    for (layer_id, entry, expected) in &entries {
        let got = reader.read_full_file(entry).unwrap();
        assert_eq!(got, expected.as_bytes());
        assert!(reader.tar_pool_len() <= 64, "tar_pool exceeded bound: {}", reader.tar_pool_len());

        let cached_slice = cache.read_range(layer_id, 0, 16).unwrap();
        assert!(cached_slice.is_some());
        assert!(cache.cached_files_len() <= 64, "cached_files exceeded bound: {}", cache.cached_files_len());
    }

    assert_eq!(reader.tar_pool_len(), 64);
    assert_eq!(cache.cached_files_len(), 64);

    // Re-read an evicted early layer to confirm seamless re-open after LRU eviction
    let got_first = reader.read_full_file(&entries[0].1).unwrap();
    assert_eq!(got_first, entries[0].2.as_bytes());
    assert_eq!(reader.tar_pool_len(), 64);
}

#[test]
fn test_buddy_mmap_slab_pool_coalescing_unmap_and_hard_cap() {
    use crate::slab::{SlabPool, DEFAULT_ARENA_BYTES, DEFAULT_LOCAL_MIN_BLOCK_BYTES};
    use std::sync::Arc;

    // 1. Buddy subdivision + coalescing in a 2 MiB local pool (1 MiB arenas, 64 KiB min block)
    let local_pool = Arc::new(SlabPool::with_block_sizes(
        2 * 1024 * 1024,
        DEFAULT_ARENA_BYTES,
        DEFAULT_LOCAL_MIN_BLOCK_BYTES,
    ));
    assert_eq!(local_pool.mapped_bytes(), 0);
    assert_eq!(local_pool.active_slab_bytes(), 0);

    {
        let _pin = local_pool.acquire_pool_guard();
        let mut s1 = local_pool.acquire_slab(64 * 1024, None).unwrap();
        let mut s2 = local_pool.acquire_slab(64 * 1024, None).unwrap();
        let s3 = local_pool.acquire_slab(128 * 1024, None).unwrap();
        s1.as_mut_slice().fill(0xAA);
        s2.as_mut_slice().fill(0xBB);
        assert_eq!(local_pool.mapped_bytes(), 1024 * 1024);
        assert_eq!(local_pool.slab_allocations(), 1);
        assert_eq!(local_pool.active_slab_bytes(), 256 * 1024);

        // Freeing s1 (64 KiB) + s2 (64 KiB) + s3 (128 KiB) coalesces back to 256 KiB,
        // and with the remaining 768 KiB in the arena, coalesces all the way to 1 MiB.
        drop(s1);
        drop(s2);
        drop(s3);
        assert_eq!(local_pool.active_slab_bytes(), 0);
        assert_eq!(local_pool.pooled_bytes(), 1024 * 1024);

        let full_arena = local_pool.acquire_slab(1024 * 1024, None).unwrap();
        assert_eq!(full_arena.capacity(), 1024 * 1024);
        assert_eq!(local_pool.slab_allocations(), 1, "coalesced 1 MiB block reused without 2nd mmap");
    }
    // Last PoolGuard dropped: all mmap arenas must be unmapped immediately.
    assert_eq!(local_pool.active_transfers(), 0);
    assert_eq!(local_pool.mapped_bytes(), 0);
    assert_eq!(local_pool.pooled_bytes(), 0);

    // 2. Hard 12 MiB cap under concurrent variable-size multi-slab requests (256 KiB min block)
    let cloud_pool = Arc::new(SlabPool::new(12 * 1024 * 1024));
    let mut handles = Vec::new();
    for t in 0..6 {
        let p = cloud_pool.clone();
        handles.push(std::thread::spawn(move || {
            let sizes = [
                5 * 1024 * 1024,
                320 * 1024,
                1024 * 1024,
                256 * 1024,
                700 * 1024,
            ];
            for step in 0..8 {
                let sz = sizes[(t + step) % sizes.len()];
                let mut slabs = p.acquire_slabs(sz, None).unwrap();
                assert_eq!(slabs.iter().map(|s| s.len()).sum::<usize>(), sz);
                for s in &mut slabs {
                    s.as_mut_slice()[0] = (t as u8).wrapping_add(step as u8);
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(cloud_pool.peak_mapped_bytes() <= 12 * 1024 * 1024);
    assert!(cloud_pool.peak_total_slab_bytes() <= 12 * 1024 * 1024);
    assert_eq!(cloud_pool.mapped_bytes(), 0);
    assert_eq!(cloud_pool.active_slab_bytes(), 0);
}
