//! Integration test suite for current persistent encrypted layer cache,
//! offline range reads, AEAD verification, open-handle eviction guards, and disk pressure.
#![allow(clippy::disallowed_methods)]

mod common;

use common::*;
use std::fs;
use std::sync::atomic::{ AtomicBool, Ordering };
use std::sync::Arc;
use tarfs_crypto::CHUNK_PLAINTEXT_SIZE as CHUNK;
use tarfs_tar::{
    IndexedTarReader,
    LayerCache,
    LayerIndex,
    OfflineRangeUnavailable,
    ViewHead,
};

#[test]
fn test_encrypted_bytes_at_rest_and_aead_verification() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir.clone()).unwrap());

    let payload = gen(1, 2 * CHUNK + 100);
    let l1 = v.write("L1", &[], vec![v.new_file("docs/blob.bin", &payload)]);
    let entry = find(&l1, "docs/blob.bin");

    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());

    // Read first chunk (64 KiB)
    let chunk0 = reader.read_at(entry, 0, CHUNK).unwrap();
    assert_eq!(chunk0, payload[..CHUNK]);

    // Verify bytes in local cache are present and encrypted at rest
    let cached_tar = cache.layer_tar_path("L1");
    assert!(cached_tar.exists(), "cached tar file must exist");
    assert!(cache.is_range_present("L1", entry.tar_offset, 1000));

    let raw_cached = fs::read(&cached_tar).unwrap();
    // Ciphertext must not match plaintext
    assert_ne!(&raw_cached[entry.tar_offset as usize..entry.tar_offset as usize + CHUNK], &payload[..CHUNK]);

    // Bitflip in cached ciphertext to test AEAD tamper detection
    let mut tampered = raw_cached.clone();
    tampered[entry.tar_offset as usize + 30] ^= 0x55;
    fs::write(&cached_tar, tampered).unwrap();

    // Clear in-memory LRU cache to force reading from disk cache
    reader.clear_cache();
    let err = reader.read_at(entry, 0, CHUNK).unwrap_err();
    assert!(
        err.to_string().contains("Chunk authentication failed"),
        "tampered cached chunk must fail AEAD authentication: {err}"
    );
}

#[test]
fn test_offline_reads_serve_cached_ranges_and_fail_uncached_ranges() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir).unwrap());

    let data1 = gen(10, CHUNK);
    let data2 = gen(20, CHUNK);
    let l1 = v.write("L1", &[], vec![
        v.new_file("file1.bin", &data1),
        v.new_file("file2.bin", &data2),
    ]);
    let entry1 = find(&l1, "file1.bin");
    let entry2 = find(&l1, "file2.bin");

    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());

    // Read file1 while online -> admitted to persistent cache
    let r1 = reader.read_at(entry1, 0, CHUNK).unwrap();
    assert_eq!(r1, data1);
    reader.clear_cache();

    // Go offline
    reader.set_offline(true);
    assert!(reader.is_offline());

    // 1. Reading file1 (cached) succeeds while offline
    let r1_offline = reader.read_at(entry1, 0, CHUNK).unwrap();
    assert_eq!(r1_offline, data1);

    // 2. Reading file2 (uncached) fails with explicit OfflineRangeUnavailable error
    let err = reader.read_at(entry2, 0, CHUNK).unwrap_err();
    let offline_err = err.downcast_ref::<OfflineRangeUnavailable>();
    assert!(
        offline_err.is_some() || err.to_string().contains("Offline: range"),
        "expected offline range unavailable error, got: {err}"
    );

    // 3. read_full_file behavior offline
    let full1 = reader.read_full_file(entry1).unwrap();
    assert_eq!(full1, data1);

    let full2_err = reader.read_full_file(entry2).unwrap_err();
    assert!(full2_err.to_string().contains("Offline: range"));
}

#[test]
fn test_partial_interrupted_downloads_never_count_as_present() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir).unwrap());

    let data = gen(42, 2 * CHUNK);
    let l1 = v.write("L1", &[], vec![v.new_file("big.bin", &data)]);
    let entry = find(&l1, "big.bin");

    // Manually write some uncommitted junk bytes into cached tar file at tar_offset
    // without recording the range in .ranges manifest (simulating interrupted write)
    let cached_tar = cache.layer_tar_path("L1");
    fs::write(&cached_tar, vec![0u8; 1000]).unwrap();

    assert!(!cache.is_range_present("L1", entry.tar_offset, 1000));

    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());
    reader.set_offline(true);

    // Offline read must reject uncommitted bytes and return offline unavailable
    let err = reader.read_at(entry, 0, 500).unwrap_err();
    assert!(err.to_string().contains("Offline: range"));
}

#[test]
fn test_shared_cache_across_views() {
    let v = TestVault::new();
    let shared_cache_dir = v.tmp.path().join("shared_cache");
    let cache = Arc::new(LayerCache::new(shared_cache_dir).unwrap());

    let data = gen(77, CHUNK);
    let l1 = v.write("L1", &[], vec![v.new_file("shared.txt", &data)]);
    let entry = find(&l1, "shared.txt");

    // Reader 1 (View A) populates the cache
    let reader_a = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());
    let read_a = reader_a.read_at(entry, 0, CHUNK).unwrap();
    assert_eq!(read_a, data);

    // Reader 2 (View B) is configured offline from the start
    let reader_b = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());
    reader_b.set_offline(true);

    // Reader 2 can read the cached chunk immediately from the shared cache
    let read_b = reader_b.read_at(entry, 0, CHUNK).unwrap();
    assert_eq!(read_b, data);
}

#[test]
fn test_open_handle_eviction_protection_and_unsynced_snapshot_protection() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = LayerCache::new(tmp.path().to_path_buf()).unwrap();

    // Populate a test layer in cache
    cache.write_range("L_evict", 0, &[1, 2, 3, 4, 5]).unwrap();
    assert!(cache.is_range_present("L_evict", 0, 5));

    // 1. Eviction must fail if layer is not confirmed remotely durable
    let unsynced_err = cache.evict_layer("L_evict", false).unwrap_err();
    assert!(unsynced_err.to_string().contains("remotely durable"));
    assert!(cache.is_range_present("L_evict", 0, 5));

    // Even if caller passes true, it must fail if not provider-confirmed durable
    let unsynced_err2 = cache.evict_layer("L_evict", true).unwrap_err();
    assert!(unsynced_err2.to_string().contains("provider-confirmed remote durability"));

    // Register provider-confirmed remote durability
    cache.mark_remotely_durable("L_evict").unwrap();

    // 2. Eviction must fail while open file handles reference this layer
    let handle = cache.acquire_handle("L_evict").unwrap();
    assert!(cache.has_open_handles("L_evict"));
    assert_eq!(cache.active_handle_count("L_evict"), 1);

    let handle_err = cache.evict_layer("L_evict", true).unwrap_err();
    assert!(handle_err.to_string().contains("active open file handles"));
    assert!(cache.is_range_present("L_evict", 0, 5));

    // 3. Once handle is dropped, eviction succeeds
    drop(handle);
    assert!(!cache.has_open_handles("L_evict"));
    cache.evict_layer("L_evict", true).unwrap();
    assert!(!cache.is_range_present("L_evict", 0, 5));
    assert!(!cache.layer_tar_path("L_evict").exists());
}

#[test]
fn test_disk_pressure_halts_cache_admission_gracefully() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir).unwrap());

    let data = gen(88, CHUNK);
    let l1 = v.write("L1", &[], vec![v.new_file("pressure.bin", &data)]);
    let entry = find(&l1, "pressure.bin");

    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());

    // Enable simulated disk pressure
    cache.set_simulated_disk_pressure(true);
    assert!(!cache.can_admit(CHUNK as u64));

    // Reading while under disk pressure succeeds by streaming from remote vault
    let read_data = reader.read_at(entry, 0, CHUNK).unwrap();
    assert_eq!(read_data, data);

    // But data is NOT admitted into the local cache
    assert!(!cache.is_range_present("L1", entry.tar_offset, CHUNK));

    // Relieve disk pressure
    cache.set_simulated_disk_pressure(false);
    assert!(cache.can_admit(CHUNK as u64));

    // Subsequent read admits data to cache
    reader.clear_cache();
    let read_again = reader.read_at(entry, 0, CHUNK).unwrap();
    assert_eq!(read_again, data);
    assert!(cache.is_range_present("L1", entry.tar_offset, CHUNK));
}

#[test]
fn test_metadata_cache_authentication_and_integrity() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = LayerCache::new(cache_dir).unwrap();

    let idx = LayerIndex {
        layer_id: "L_meta".into(),
        parents: vec![],
        view_name: "main".into(),
        message: "test meta".into(),
        created_at: "2026-11-09T00:00:00Z".into(),
        entries: vec![],
    };

    let head = ViewHead {
        view_name: "main".into(),
        head_layer_id: Some("L_meta".into()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-09T00:00:00Z".into(),
    };

    // Cache verified index and head
    cache.cache_layer_index(&v.mk, &idx).unwrap();
    cache.cache_view_head(&v.mk, &head).unwrap();

    // Load and authenticate
    let loaded_idx = cache.load_cached_index(&v.mk, "L_meta").unwrap().unwrap();
    assert_eq!(loaded_idx.layer_id, "L_meta");

    let loaded_head = cache.load_cached_head(&v.mk, "main").unwrap().unwrap();
    assert_eq!(loaded_head.head_layer_id.as_deref(), Some("L_meta"));

    // Corrupt cached index file
    let idx_file = cache.metadata_dir().join("L_meta.idx.enc");
    let mut bytes = fs::read(&idx_file).unwrap();
    bytes[10] ^= 0xFF;
    fs::write(&idx_file, bytes).unwrap();

    // Authenticated load must fail
    assert!(cache.load_cached_index(&v.mk, "L_meta").is_err());
}

#[test]
fn test_manifest_layer_id_validation_prevents_directory_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = LayerCache::new(tmp.path().join("cache")).unwrap();

    // 1. Manually craft a manifest file whose content declares a directory traversal layer ID
    let manifest_path = cache.layer_ranges_path("L_legit");
    let evil_manifest = r#"{
        "layer_id": "../../evil_layer",
        "complete": false,
        "ranges": {"ranges": [[0, 100]]}
    }"#;
    fs::write(&manifest_path, evil_manifest.as_bytes()).unwrap();

    // Loading manifest must fail and reject the traversal ID
    assert!(!cache.is_range_present("L_legit", 0, 50));
    assert!(cache.read_range("L_legit", 0, 50).unwrap().is_none());

    // write_range must reject corrupted manifest mismatch and never write outside layers/
    let outside_file = tmp.path().join("evil_layer.ranges");
    assert!(!outside_file.exists());
    let _ = cache.write_range("L_legit", 50, &[1; 50]);
    assert!(!outside_file.exists(), "must not write outside cache layers dir");
}

#[test]
fn test_read_at_and_read_full_file_succeed_even_when_cache_write_fails() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir).unwrap());

    let data = gen(99, CHUNK);
    let l1 = v.write("L1", &[], vec![v.new_file("fault.bin", &data)]);
    let entry = find(&l1, "fault.bin");

    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());

    // Make the cached tar path a directory so writing to it produces an I/O error (simulating ENOSPC/write failure)
    let bad_tar = cache.layer_tar_path("L1");
    fs::create_dir_all(&bad_tar).unwrap();

    // 1. read_at must still succeed by streaming from remote vault without failing
    let read_chunk = reader.read_at(entry, 0, CHUNK).unwrap();
    assert_eq!(read_chunk, data);

    // 2. read_full_file must also succeed despite cache write failure
    reader.clear_cache();
    let full_read = reader.read_full_file(entry).unwrap();
    assert_eq!(full_read, data);

    // Clean up directory to allow test directory cleanup
    fs::remove_dir(&bad_tar).unwrap();
}

#[test]
fn test_full_file_read_warms_cache_and_enables_offline_reopen() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");

    let data = gen(123, 2 * CHUNK + 50);
    let l1 = v.write("L1", &[], vec![v.new_file("full_warm.bin", &data)]);
    let entry = find(&l1, "full_warm.bin");

    // Scope 1: Online reader performs full-file read
    {
        let cache = Arc::new(LayerCache::new(cache_dir.clone()).unwrap());
        let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
            .with_layer_cache(cache.clone());

        let read_full = reader.read_full_file(entry).unwrap();
        assert_eq!(read_full, data);

        // Verify the entire file range is cached
        assert!(cache.is_range_present("L1", entry.tar_offset, entry.tar_length as usize));
    }

    // Scope 2: Brand-new LayerCache and reader instance opened in offline mode
    {
        let reopened_cache = Arc::new(LayerCache::new(cache_dir).unwrap());
        let offline_reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
            .with_layer_cache(reopened_cache);
        offline_reader.set_offline(true);

        // read_full_file succeeds completely offline from cache
        let offline_full = offline_reader.read_full_file(entry).unwrap();
        assert_eq!(offline_full, data);

        // read_at chunk by chunk also succeeds offline
        let chunk1 = offline_reader.read_at(entry, CHUNK as u64, CHUNK).unwrap();
        assert_eq!(chunk1, data[CHUNK..2 * CHUNK]);
    }
}

#[test]
fn test_concurrent_disjoint_range_writes_preserve_all_ranges() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir.clone()).unwrap());

    let thread_count = 8;
    let range_size = 1000u64;
    let mut handles = Vec::new();

    for t in 0..thread_count {
        let cache = cache.clone();
        handles.push(std::thread::spawn(move || {
            let offset = t * 2000;
            let data = vec![t as u8; range_size as usize];
            cache.write_range("L_concurrent", offset, &data).unwrap();
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Verify all ranges are present in memory
    for t in 0..thread_count {
        let offset = t * 2000;
        assert!(cache.is_range_present("L_concurrent", offset, range_size as usize));
    }

    // Drop and reopen to verify on-disk persistence of all disjoint ranges
    drop(cache);
    let reopened = LayerCache::new(cache_dir).unwrap();
    for t in 0..thread_count {
        let offset = t * 2000;
        assert!(
            reopened.is_range_present("L_concurrent", offset, range_size as usize),
            "range for thread {t} must be present in reopened manifest"
        );
        let read = reopened.read_range("L_concurrent", offset, range_size as usize).unwrap().unwrap();
        assert_eq!(read, vec![t as u8; range_size as usize]);
    }
}

#[test]
fn test_concurrent_handle_open_versus_evict_is_serialized_and_atomic() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());

    cache.write_range("L_lease", 0, &[1, 2, 3, 4]).unwrap();
    cache.mark_remotely_durable("L_lease").unwrap();

    // 1. Holding a handle prevents eviction
    let handle = cache.acquire_handle("L_lease").unwrap();
    assert_eq!(cache.active_handle_count("L_lease"), 1);
    let evict_err = cache.evict_layer("L_lease", true).unwrap_err();
    assert!(evict_err.to_string().contains("active open file handles"));
    assert!(cache.is_range_present("L_lease", 0, 4));

    // 2. reader.open_handle wires directly to the cache
    let v = TestVault::new();
    let l1 = v.write("L1", &[], vec![v.new_file("f", b"hello")]);
    let entry = find(&l1, "f");
    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone());

    let entry_handle = reader.open_handle(entry).unwrap().unwrap();
    assert_eq!(entry_handle.layer_id(), "L1");
    assert!(cache.has_open_handles("L1"));
    drop(entry_handle);
    assert!(!cache.has_open_handles("L1"));

    // 3. Dropping the lease allows eviction to succeed cleanly
    drop(handle);
    assert!(!cache.has_open_handles("L_lease"));
    cache.evict_layer("L_lease", true).unwrap();
    assert!(!cache.is_range_present("L_lease", 0, 4));
}

#[test]
fn test_cache_persistence_across_process_restart() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");

    let data1 = gen(111, CHUNK);
    let data2 = gen(222, CHUNK);
    let l1 = v.write("L1", &[], vec![
        v.new_file("p1.bin", &data1),
        v.new_file("p2.bin", &data2),
    ]);
    let entry1 = find(&l1, "p1.bin");
    let entry2 = find(&l1, "p2.bin");

    // Phase 1: Populate cache for p1.bin and view head/index
    {
        let cache = Arc::new(LayerCache::new(cache_dir.clone()).unwrap());
        let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
            .with_layer_cache(cache.clone());

        let _ = reader.read_at(entry1, 0, CHUNK).unwrap();
        cache.cache_layer_index(&v.mk, &l1).unwrap();

        let head = ViewHead {
            view_name: "main".into(),
            head_layer_id: Some("L1".into()),
            parent_heads: Vec::new(),
            generation: 1,
            updated_at: "2026-11-09T00:00:00Z".into(),
        };
        cache.cache_view_head(&v.mk, &head).unwrap();
    } // Cache and reader fully dropped

    // Phase 2: Simulate process restart with new LayerCache and reader
    {
        let reopened_cache = Arc::new(LayerCache::new(cache_dir).unwrap());
        let reopened_reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
            .with_layer_cache(reopened_cache.clone());
        reopened_reader.set_offline(true);

        // Cached index and head must be authenticated and valid
        let idx = reopened_cache.load_cached_index(&v.mk, "L1").unwrap().unwrap();
        assert_eq!(idx.layer_id, "L1");
        let head = reopened_cache.load_cached_head(&v.mk, "main").unwrap().unwrap();
        assert_eq!(head.head_layer_id.as_deref(), Some("L1"));

        // p1.bin is cached -> offline read must succeed
        let offline_data = reopened_reader.read_at(entry1, 0, CHUNK).unwrap();
        assert_eq!(offline_data, data1);

        // p2.bin was never cached -> offline read must fail with explicit unavailable error
        let uncached_err = reopened_reader.read_at(entry2, 0, CHUNK).unwrap_err();
        assert!(uncached_err.to_string().contains("Offline: range"));
    }
}

#[test]
fn test_concurrent_racing_handle_open_versus_evict() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());
    let layer_id = "L_race";
    cache.write_range(layer_id, 0, &[1, 2, 3, 4]).unwrap();
    cache.mark_remotely_durable(layer_id).unwrap();

    let running = Arc::new(AtomicBool::new(true));
    let mut handles = Vec::new();

    // 4 reader/lease threads racing to acquire/release handles
    for _ in 0..4 {
        let c = cache.clone();
        let r = running.clone();
        handles.push(std::thread::spawn(move || {
            let mut iters = 0;
            while r.load(Ordering::Relaxed) && iters < 200 {
                iters += 1;
                match c.acquire_handle(layer_id) {
                    Ok(guard) => {
                        assert_eq!(guard.layer_id(), layer_id);
                        assert!(c.has_open_handles(layer_id));
                        // Eviction must fail while this handle is held
                        let evict_res = c.evict_layer(layer_id, true);
                        assert!(evict_res.is_err(), "eviction must fail while handle is held");
                        std::thread::yield_now();
                        drop(guard);
                    }
                    Err(e) => {
                        // If acquisition failed, it must be because eviction is currently in progress
                        let msg = e.to_string();
                        assert!(
                            msg.contains("being evicted") || msg.contains("active open file handles"),
                            "unexpected error: {msg}"
                        );
                    }
                }
                std::thread::yield_now();
            }
        }));
    }

    // 2 evictor threads racing to evict and re-warm the cache
    for _ in 0..2 {
        let c = cache.clone();
        let r = running.clone();
        handles.push(std::thread::spawn(move || {
            let mut iters = 0;
            while r.load(Ordering::Relaxed) && iters < 200 {
                iters += 1;
                match c.evict_layer(layer_id, true) {
                    Ok(()) => {
                        // Evicted successfully: no open handles existed at commit point
                        assert!(!c.has_open_handles(layer_id));
                        // Re-write range to keep the race lively
                        let _ = c.write_range(layer_id, 0, &[1, 2, 3, 4]);
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        assert!(
                            msg.contains("active open file handles") || msg.contains("being evicted"),
                            "unexpected error: {msg}"
                        );
                    }
                }
                std::thread::yield_now();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn test_eviction_failure_clears_evicting_state_and_preserves_consistency() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());

    // Fault Scenario 1: Failure to remove ranges manifest (e.g. read-only layers directory on Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let layer_id = "L_fail_ranges";
        cache.write_range(layer_id, 0, &[10, 20, 30, 40]).unwrap();
        cache.mark_remotely_durable(layer_id).unwrap();
        assert!(cache.is_range_present(layer_id, 0, 4));

        // Make layers_dir read-only so removing files fails with EACCES
        let layers_dir = cache.layers_dir();
        fs::set_permissions(&layers_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let evict_err = cache.evict_layer(layer_id, true).unwrap_err();
        assert!(evict_err.to_string().contains("Failed to remove cached ranges"));

        // In-memory evicting flag must be cleared on failure:
        // Handle acquisition must succeed immediately
        let handle = cache.acquire_handle(layer_id).unwrap();
        assert_eq!(cache.active_handle_count(layer_id), 1);
        drop(handle);

        // Tar file was not removed, manifest is still valid, and range reads still work
        assert!(cache.is_range_present(layer_id, 0, 4));

        // Restore permissions and retry eviction
        fs::set_permissions(&layers_dir, fs::Permissions::from_mode(0o700)).unwrap();
        cache.evict_layer(layer_id, true).unwrap();
        assert!(!cache.is_range_present(layer_id, 0, 4));
    }

    // Fault Scenario 2: Ranges manifest is removed, but tar removal fails
    {
        let layer_id = "L_fail_tar";
        cache.write_range(layer_id, 0, &[11, 22, 33, 44]).unwrap();
        cache.mark_remotely_durable(layer_id).unwrap();
        assert!(cache.is_range_present(layer_id, 0, 4));

        let tar_path = cache.layer_tar_path(layer_id);
        // Replace tar_path with a non-empty directory so fs::remove_file fails
        fs::remove_file(&tar_path).unwrap();
        fs::create_dir(&tar_path).unwrap();
        let sub_file = tar_path.join("blocker");
        fs::write(&sub_file, b"cannot remove dir as file").unwrap();

        let evict_err = cache.evict_layer(layer_id, true).unwrap_err();
        assert!(evict_err.to_string().contains("Failed to remove cached tar"));

        // In-memory evicting flag must be cleared on failure:
        // Handle acquisition must succeed
        let handle = cache.acquire_handle(layer_id).unwrap();
        drop(handle);

        // Manifest was removed, so manifest cache reports 0 ranges present
        assert!(!cache.is_range_present(layer_id, 0, 4));
        // read_range returns Ok(None) (cache miss) instead of erroring or panicking
        assert_eq!(cache.read_range(layer_id, 0, 4).unwrap(), None);

        // Remove the blocker directory and retry eviction: must succeed cleanly
        fs::remove_file(&sub_file).unwrap();
        fs::remove_dir(&tar_path).unwrap();
        cache.evict_layer(layer_id, true).unwrap();
    }

    // Remote read fallback when cached tar was damaged or partially removed
    {
        let v = TestVault::new();
        let cache_dir = v.tmp.path().join("cache");
        let cache = Arc::new(LayerCache::new(cache_dir).unwrap());
        let data = gen(42, CHUNK);
        let l1 = v.write("L1_fallback", &[], vec![v.new_file("fall.bin", &data)]);
        let entry = find(&l1, "fall.bin");

        let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
            .with_layer_cache(cache.clone());

        // Warm cache
        let r1 = reader.read_at(entry, 0, 100).unwrap();
        assert_eq!(r1, data[0..100]);
        assert!(cache.is_range_present("L1_fallback", entry.tar_offset, 100));

        // Corrupt/truncate the cached tar file
        let tar_path = cache.layer_tar_path("L1_fallback");
        fs::write(&tar_path, b"too short").unwrap();

        // Reading through reader must fall back to remote vault without returning an error
        let r2 = reader.read_at(entry, 0, 100).unwrap();
        assert_eq!(r2, data[0..100], "must cleanly fall back to remote reading");
    }
}

#[test]
fn test_stale_orphan_cache_cleanup_and_pinned_layer_preservation() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());

    // 1. Populate cached layers
    cache.write_range("L1_active", 0, &[1, 2, 3]).unwrap();
    cache.write_range("L2_pinned", 0, &[4, 5, 6]).unwrap();
    cache.write_range("L3_orphan", 0, &[7, 8, 9]).unwrap();
    cache.write_range("L4_unsynced", 0, &[10, 11, 12]).unwrap();

    // Mark confirmed remote durability on L1, L2, L3 (L4 is left unconfirmed/unsynced)
    cache.mark_remotely_durable("L1_active").unwrap();
    cache.mark_remotely_durable("L2_pinned").unwrap();
    cache.mark_remotely_durable("L3_orphan").unwrap();

    let list = cache.list_cached_layers().unwrap();
    assert_eq!(list, vec!["L1_active", "L2_pinned", "L3_orphan", "L4_unsynced"]);

    // 2. Acquire a lease guard pinning L2_pinned
    let handle = cache.acquire_handle("L2_pinned").unwrap();

    // 3. Run stale/orphan cleanup where only L1_active is referenced in active DAG
    let evicted = cache
        .cleanup_stale_or_orphan_layers(&["L1_active".to_string()], true)
        .unwrap();
    assert_eq!(evicted, 1, "only L3_orphan should be evicted");

    // L3_orphan is gone
    assert!(!cache.is_range_present("L3_orphan", 0, 3));
    // L1_active is preserved because it is active in DAG
    assert!(cache.is_range_present("L1_active", 0, 3));
    // L2_pinned is preserved despite being unreferenced because it has an active lease!
    assert!(cache.is_range_present("L2_pinned", 0, 3));
    // L4_unsynced is preserved because it lacks provider-confirmed durability!
    assert!(cache.is_range_present("L4_unsynced", 0, 3));

    // 4. Release handle lease on L2_pinned
    drop(handle);

    // 5. Run cleanup again: L2_pinned is now eligible and evicted, while L4_unsynced is still preserved
    let evicted2 = cache
        .cleanup_stale_or_orphan_layers(&["L1_active".to_string()], true)
        .unwrap();
    assert_eq!(evicted2, 1, "L2_pinned should now be evicted");
    assert!(!cache.is_range_present("L2_pinned", 0, 3));
    assert!(cache.is_range_present("L1_active", 0, 3));
    assert!(cache.is_range_present("L4_unsynced", 0, 3));
}

#[test]
fn test_automatic_space_reclamation_under_disk_pressure() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());

    // Populate candidate layers
    cache.write_range("L_c1", 0, &[1; 100]).unwrap();
    cache.write_range("L_c2", 0, &[2; 200]).unwrap();
    cache.mark_remotely_durable("L_c1").unwrap();
    cache.mark_remotely_durable("L_c2").unwrap();

    // Set space limits: threshold 1000 bytes, available 1020 bytes
    cache.set_min_free_bytes(1000);
    cache.set_simulated_available_space(Some(1020));
    assert!(!cache.can_admit(50));

    // Pin L_c1 with open handle
    let handle = cache.acquire_handle("L_c1").unwrap();

    // Reclaim space: candidate L_c1 is pinned and skipped, L_c2 is evicted
    let reclaimed = cache
        .reclaim_space(50, &["L_c1".to_string(), "L_c2".to_string()])
        .unwrap();
    assert!(reclaimed >= 200);

    // L_c1 was preserved, L_c2 was evicted
    assert!(cache.is_range_present("L_c1", 0, 100));
    assert!(!cache.is_range_present("L_c2", 0, 200));

    drop(handle);
}

#[test]
fn test_write_range_triggers_automatic_space_reclamation() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());

    // Populate candidate layers
    cache.write_range("L_old_evictable", 0, &[1; 500]).unwrap();
    cache.write_range("L_pinned_keep", 0, &[2; 500]).unwrap();
    cache.mark_remotely_durable("L_old_evictable").unwrap();
    cache.mark_remotely_durable("L_pinned_keep").unwrap();

    let lease = cache.acquire_handle("L_pinned_keep").unwrap();

    // Configure free space threshold: 1000 bytes required
    cache.set_min_free_bytes(1000);
    // Set simulated available space to 1050 bytes
    cache.set_simulated_available_space(Some(1050));

    // Trying to admit 100 bytes requires 1000 + 100 = 1100 bytes, but only 1050 is available!
    assert!(!cache.can_admit(100));

    let cached_before = cache.list_cached_layers().unwrap();
    assert!(cached_before.contains(&"L_old_evictable".to_string()));

    // Calling write_range triggers reclaim_space on unpinned durable candidates:
    // L_pinned_keep is pinned by handle lease and preserved.
    // L_old_evictable is evicted, freeing 500 bytes and increasing available space!
    // Now can_admit(100) succeeds, and write_range admits the new range!
    let admitted = cache.write_range("L_new_candidate", 0, &[3; 100]).unwrap();
    assert!(admitted, "write_range should successfully admit data after space reclamation");

    // L_old_evictable was automatically reclaimed/evicted under pressure
    assert!(!cache.is_range_present("L_old_evictable", 0, 500));
    // L_pinned_keep was preserved by open handle lease
    assert!(cache.is_range_present("L_pinned_keep", 0, 500));
    // The new range was successfully admitted and is present
    assert!(cache.is_range_present("L_new_candidate", 0, 100));

    drop(lease);
}

#[test]
fn test_write_range_no_deadlock_when_reclaiming_for_existing_cached_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());

    // Target layer already in cache with some ranges
    cache.write_range("L_target", 0, &[1; 200]).unwrap();
    cache.mark_remotely_durable("L_target").unwrap();

    // Another evictable durable layer
    cache.write_range("L_other", 0, &[2; 600]).unwrap();
    cache.mark_remotely_durable("L_other").unwrap();

    // Configure space limit so writing another 100 bytes to L_target requires space reclamation
    cache.set_min_free_bytes(1000);
    cache.set_simulated_available_space(Some(1050));
    assert!(!cache.can_admit(100));

    // write_range to L_target (which is already in the cache):
    // Must NOT deadlock by trying to lock L_target while holding L_target lock during reclamation!
    // L_target is excluded from reclamation candidates. L_other is evicted.
    let admitted = cache.write_range("L_target", 200, &[3; 100]).unwrap();
    assert!(admitted);

    // L_other was evicted, L_target ranges are all intact
    assert!(!cache.is_range_present("L_other", 0, 600));
    assert!(cache.is_range_present("L_target", 0, 200));
    assert!(cache.is_range_present("L_target", 200, 100));
}

#[test]
fn test_unsynced_layer_without_remote_durability_is_ineligible_for_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = Arc::new(LayerCache::new(tmp.path().join("cache")).unwrap());

    cache.write_range("L_local_unsynced", 0, &[9; 500]).unwrap();
    // Do NOT mark remotely durable!

    // Direct eviction attempt must fail closed
    let err = cache.evict_layer("L_local_unsynced", true).unwrap_err();
    assert!(err.to_string().contains("provider-confirmed remote durability"));

    // Automatic space reclamation must skip L_local_unsynced
    cache.set_min_free_bytes(1000);
    cache.set_simulated_available_space(Some(500));
    let reclaimed = cache
        .reclaim_space(200, &["L_local_unsynced".to_string()])
        .unwrap();
    assert_eq!(reclaimed, 0);
    assert!(cache.is_range_present("L_local_unsynced", 0, 500));
}

#[test]
fn test_mode_a_bypass_cache_for_local_tar_zero_duplicate_tar() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir).unwrap());

    let payload = gen(77, 2 * CHUNK + 100);
    let l1 = v.write("L1", &[], vec![v.new_file("docs/mode_a.bin", &payload)]);
    let entry = find(&l1, "docs/mode_a.bin");

    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone())
        .with_bypass_cache_for_local_tar(true);
    assert!(reader.is_bypass_cache_for_local_tar());

    // open_handle returns a lease that pins both LayerCache and the local .tar descriptor
    let lease = reader
        .open_handle(entry)
        .unwrap()
        .expect("Mode A local-tar bypass must still return an open-handle lease");
    assert!(cache.has_open_handles("L1"));
    assert!(reader.has_open_handles("L1"));
    drop(lease);
    assert!(!cache.has_open_handles("L1"));
    assert!(!reader.has_open_handles("L1"));

    // read_at and read_full_file succeed directly from <vault_dir>/layers/L1.tar
    let part = reader.read_at(entry, 0, CHUNK + 50).unwrap();
    assert_eq!(part, payload[..CHUNK + 50]);
    let full = reader.read_full_file(entry).unwrap();
    assert_eq!(full, payload);

    // Zero duplicate .tar blocks or range manifests written to <cache_dir>/layers/
    assert!(
        !cache.layer_tar_path("L1").exists(),
        "Mode A direct local tar read must not duplicate .tar into LayerCache"
    );
    assert!(!cache.is_range_present("L1", entry.tar_offset, CHUNK));

    // Offline reads still succeed directly from local <vault_dir>/layers/L1.tar
    reader.set_offline(true);
    reader.clear_cache();
    assert_eq!(reader.read_at(entry, CHUNK as u64, 100).unwrap(), payload[CHUNK..CHUNK + 100]);
    assert_eq!(reader.read_full_file(entry).unwrap(), payload);

    // If local <vault_dir>/layers/L1.tar is absent while offline, fails closed with OfflineRangeUnavailable
    reader.clear_cache();
    reader.clear_tar_pool();
    fs::remove_file(v.tar_path("L1")).unwrap();
    let err_at = reader.read_at(entry, 0, 64).unwrap_err();
    assert!(err_at.downcast_ref::<OfflineRangeUnavailable>().is_some());
    let err_full = reader.read_full_file(entry).unwrap_err();
    assert!(err_full.downcast_ref::<OfflineRangeUnavailable>().is_some());
}

#[test]
fn test_mode_a_open_handle_survives_compaction_and_local_layer_removal() {
    let v = TestVault::new();
    let cache_dir = v.tmp.path().join("cache");
    let cache = Arc::new(LayerCache::new(cache_dir).unwrap());

    let payload = gen(99, 2 * CHUNK + 256);
    let dead = gen(42, 4096);
    let l1 = v.write(
        "L1",
        &[],
        vec![
            v.new_file("docs/pinned.bin", &payload),
            v.new_file("docs/dead.bin", &dead),
        ],
    );
    let entry = find(&l1, "docs/pinned.bin");

    let reader = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 32)
        .with_layer_cache(cache.clone())
        .with_bypass_cache_for_local_tar(true);

    // 1. Open a file handle on L1 while local-tar bypass is active
    let open_handle = reader
        .open_handle(entry)
        .unwrap()
        .expect("open_handle must return a lease when local-tar bypass is active");
    assert!(cache.has_open_handles("L1"));
    assert!(reader.has_open_handles("L1"));

    // Read an initial range through the open handle
    assert_eq!(reader.read_at(entry, 0, 128).unwrap(), payload[..128]);
    assert!(!cache.layer_tar_path("L1").exists());

    // 2. Compact L1 -> C1, delete L1.tar from local vault, and clear caches/tar_pool
    tarfs_tar::compact_layers_zero_reencrypt(
        &v.dir,
        &v.mk,
        "C1",
        "main",
        "2026-11-21T00:00:00Z",
        vec![entry.clone()],
    )
    .unwrap();
    fs::remove_file(v.tar_path("L1")).unwrap();
    reader.clear_cache();
    reader.clear_tar_pool();

    // 3. Continue reading remaining chunks through the still-open handle
    assert_eq!(
        reader.read_at(entry, CHUNK as u64, CHUNK + 100).unwrap(),
        payload[CHUNK..2 * CHUNK + 100]
    );
    assert_eq!(reader.read_full_file(entry).unwrap(), payload);

    // 4. Closing the handle releases the lease and pinned descriptor
    drop(open_handle);
    assert!(!cache.has_open_handles("L1"));
    assert!(!reader.has_open_handles("L1"));

    reader.clear_cache();
    reader.clear_tar_pool();
    assert!(reader.read_at(entry, 0, 64).is_err());
}
