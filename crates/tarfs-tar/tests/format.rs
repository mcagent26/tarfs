//! Archive format, offsets, padding, random reads, cache behaviour and writer input rejection.
#![allow(clippy::disallowed_methods)]

mod common;

use common::*;
use std::fs;
use std::io::Read;
use tar::Archive;
use tarfs_crypto::{ CHUNK_FRAME_SIZE, CHUNK_PLAINTEXT_SIZE as CHUNK, MasterKey };
use tarfs_tar::{ EntryKind, IndexedTarReader, NewLayerItem, write_layer_tar };

const SIZES: &[usize] = &[0, 1, 511, 512, 513, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7];

#[test]
fn offsets_padding_and_metadata_match_real_ustar_layout() {
    let v = TestVault::new();
    let mut items = vec![v.dir_item("docs")];
    for (i, n) in SIZES.iter().enumerate() {
        items.push(v.new_file(&format!("docs/f{i}.bin"), &gen(i as u64, *n)));
    }
    items.push(NewLayerItem::Symlink {
        path: "docs/link".into(),
        target: "f1.bin".into(),
        uid: 1,
        gid: 2,
        mtime_sec: 5,
    });
    let idx = v.write("L1", &[], items);

    let tar_bytes = fs::read(v.tar_path("L1")).unwrap();
    assert_eq!(tar_bytes.len() % 512, 0, "archive is block aligned");

    let mut archive = Archive::new(&tar_bytes[..]);
    let mut seen_blobs = 0;
    let mut last_name = String::new();
    for e in archive.entries().unwrap() {
        let e = e.unwrap();
        let name = e.path().unwrap().to_string_lossy().into_owned();
        assert!(name == ".tarfs_meta.enc" || (name.starts_with("blobs/") && name.len() == 6 + 32 + 4));
        if name.starts_with("blobs/") {
            let ent = idx
                .entries
                .iter()
                .find(|x| x.kind == EntryKind::File && format!("blobs/{}.enc", hex::encode(x.file_id)) == name)
                .expect("blob has index entry");
            assert_eq!(e.raw_file_position(), ent.tar_offset);
            assert_eq!(e.size(), ent.tar_length);
            assert_eq!(ent.tar_offset % 512, 0);
            seen_blobs += 1;
        }
        last_name = name;
    }
    assert_eq!(last_name, ".tarfs_meta.enc", "meta entry is last");
    assert_eq!(seen_blobs, SIZES.len());

    // Names must not leak user paths.
    assert!(!tar_bytes.windows(5).any(|w| w == b"docs/"));

    let reader = v.reader();
    for (i, n) in SIZES.iter().enumerate() {
        let e = find(&idx, &format!("docs/f{i}.bin"));
        let want = gen(i as u64, *n);
        assert_eq!(e.size, *n as u64);
        assert_eq!(e.blake3_hex, blake3::hash(&want).to_hex().to_string());
        assert_eq!(reader.read_full_file(e).unwrap(), want);
        assert_eq!((e.mode, e.uid, e.gid, e.mtime_sec), (0o640, 501, 20, 1_700_000_000));
    }
    let link = find(&idx, "docs/link");
    assert_eq!(link.symlink_target.as_deref(), Some("f1.bin"));
    assert_eq!(find(&idx, "docs").kind, EntryKind::Directory);
}

#[test]
fn random_ranges_match_source_bytes() {
    let v = TestVault::new();
    let data = gen(42, 5 * CHUNK + 1234);
    let idx = v.write("L1", &[], vec![v.new_file("big", &data)]);
    let e = find(&idx, "big");
    let r = v.reader();

    let n = data.len();
    let mut cases = vec![
        (0, 0), (0, 1), (0, n), (n - 1, 1), (n - 1, 100), (n, 10), (n + 5, 10),
        (CHUNK - 1, 2), (CHUNK, 1), (CHUNK - 1, CHUNK + 2), (2 * CHUNK - 3, 3 * CHUNK),
        (0, usize::MAX / 2),
    ];
    let mut x = 12345u64;
    for _ in 0..200 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let off = (x >> 33) as usize % (n + 10);
        let len = (x >> 11) as usize % (2 * CHUNK);
        cases.push((off, len));
    }
    for (off, len) in cases {
        let got = r.read_at(e, off as u64, len).unwrap();
        let end = off.saturating_add(len).min(n);
        let want = if off >= n { &[][..] } else { &data[off..end] };
        assert_eq!(got, want, "off={off} len={len}");
    }
}

#[test]
fn reads_fetch_only_required_encrypted_chunks_and_use_cache() {
    let v = TestVault::new();
    let data = gen(7, 6 * CHUNK);
    let idx = v.write("L1", &[], vec![v.new_file("big", &data), v.new_file("other", &gen(8, CHUNK))]);
    let e = find(&idx, "big");
    let r = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 64).with_read_trace();

    // 100 bytes in the middle of chunk 3 -> exactly one encrypted frame is read.
    let got = r.read_at(e, 3 * CHUNK as u64 + 10, 100).unwrap();
    assert_eq!(got, &data[3 * CHUNK + 10..3 * CHUNK + 110]);
    let frame_start = e.tar_offset + 3 * CHUNK_FRAME_SIZE as u64;
    let trace = r.take_read_trace();
    assert!(!trace.is_empty());
    for (_, off, len) in &trace {
        assert!(*off >= frame_start && off + len <= frame_start + CHUNK_FRAME_SIZE as u64, "{off}+{len}");
    }
    let s = r.stats();
    assert_eq!((s.cache_hits, s.cache_misses, s.tar_bytes_read, s.tar_opens), (0, 1, CHUNK_FRAME_SIZE as u64, 1));

    // Same chunk again: served from cache, no tar IO.
    r.read_at(e, 3 * CHUNK as u64, 50).unwrap();
    let s = r.stats();
    assert_eq!((s.cache_hits, s.cache_misses, s.tar_bytes_read, s.tar_opens), (1, 1, CHUNK_FRAME_SIZE as u64, 1));

    // Spanning chunks 3..=4: chunk 3 cached, only chunk 4 fetched.
    r.read_at(e, 4 * CHUNK as u64 - 10, 20).unwrap();
    let s = r.stats();
    assert_eq!((s.cache_hits, s.cache_misses, s.tar_bytes_read), (2, 2, 2 * CHUNK_FRAME_SIZE as u64));

    // Zero-length / past-EOF reads do no IO at all.
    r.reset_stats();
    assert!(r.read_at(e, 0, 0).unwrap().is_empty());
    assert!(r.read_at(e, e.size, 10).unwrap().is_empty());
    assert_eq!(r.stats().tar_bytes_read, 0);
    assert_eq!(r.stats().tar_opens, 0);
}

#[test]
fn lru_cache_evicts_oldest_chunks() {
    let v = TestVault::new();
    let chunks = 24;
    let data = gen(9, chunks * CHUNK);
    let idx = v.write("L1", &[], vec![v.new_file("big", &data)]);
    let e = find(&idx, "big");
    let r = IndexedTarReader::new(v.dir.clone(), v.mk.clone(), 16); // capacity floor is 16 chunks
    for c in 0..chunks {
        r.read_at(e, (c * CHUNK) as u64, 1).unwrap();
    }
    r.reset_stats();
    r.read_at(e, 0, 1).unwrap(); // evicted
    assert_eq!(r.stats().cache_misses, 1);
    r.read_at(e, ((chunks - 1) * CHUNK) as u64, 1).unwrap(); // hot
    assert_eq!(r.stats().cache_hits, 1);
    r.clear_cache();
    r.read_at(e, ((chunks - 1) * CHUNK) as u64, 1).unwrap();
    assert_eq!(r.stats().cache_misses, 2);
}

#[test]
fn reader_rejects_wrong_key_bad_offsets_and_inconsistent_entries() {
    let v = TestVault::new();
    let idx = v.write("L1", &[], vec![v.new_file("f", &gen(1, 2 * CHUNK)), v.dir_item("d")]);
    let e = find(&idx, "f").clone();

    let wrong = IndexedTarReader::new(v.dir.clone(), MasterKey::generate(), 16);
    assert!(wrong.read_at(&e, 0, 10).is_err());
    assert!(wrong.read_full_file(&e).is_err());

    let r = v.reader();
    let mut bad = e.clone();
    bad.tar_offset += 512; // aligned but wrong -> authentication failure, never garbage
    assert!(r.read_at(&bad, 0, 10).is_err());
    bad = e.clone();
    bad.tar_offset = u64::MAX - 100; // range overflow / out of file
    assert!(r.read_at(&bad, 0, 10).is_err());
    bad = e.clone();
    bad.tar_length -= 1;
    assert!(r.read_at(&bad, 0, 10).is_err());
    bad = e.clone();
    bad.size = u64::MAX;
    assert!(r.read_at(&bad, 0, 10).is_err());
    bad = e.clone();
    bad.blob_layer_id = "../L1".into();
    assert!(r.read_at(&bad, 0, 10).is_err());
    bad = e.clone();
    bad.blob_layer_id = "missing".into();
    assert!(r.read_at(&bad, 0, 10).is_err());
    assert!(r.read_at(find(&idx, "d"), 0, 1).is_err());
    assert!(r.read_at(&e, 0, 10).is_ok());
}

#[test]
fn writer_rejects_bad_inputs_without_leaving_files() {
    let v = TestVault::new();
    let write = |layer: &str, items: Vec<NewLayerItem>| {
        write_layer_tar(&v.dir, &v.mk, layer, vec![], "main", "m", "2026-11-08T00:00:00Z", items)
    };
    for bad in ["../x", "/abs", "a//b", "a/../b", "", "a/", ".", "a\0b"] {
        assert!(write("L1", vec![v.new_file(bad, b"x")]).is_err(), "path {bad:?}");
    }
    assert!(write("L1", vec![v.new_file("a", b"1"), v.new_file("a", b"2")]).is_err());
    for bad_id in ["../evil", "a/b", "", ".hidden", "a..b", "sp ace"] {
        assert!(write(bad_id, vec![]).is_err(), "id {bad_id:?}");
    }
    let missing = NewLayerItem::NewFile {
        path: "m".into(), mode: 0, uid: 0, gid: 0, mtime_sec: 0,
        source_path: v.tmp.path().join("does-not-exist"), xattrs: Default::default(),
    };
    assert!(write("L1", vec![v.new_file("ok", b"ok"), missing]).is_err());
    assert!(write_layer_tar(&v.dir, &v.mk, "L1", vec!["L1".into()], "main", "m", "2026-11-08T00:00:00Z", vec![]).is_err());
    assert!(write_layer_tar(&v.dir, &v.mk, "L1", vec!["a".into(), "a".into()], "main", "m", "2026-11-08T00:00:00Z", vec![]).is_err());
    assert!(write_layer_tar(&v.dir, &v.mk, "L1", vec!["a".into(), "b".into(), "c".into()], "main", "m", "2026-11-08T00:00:00Z", vec![]).is_err());
    assert!(write_layer_tar(&v.dir, &v.mk, "L1", vec![], "main", "m", "invalid-timestamp", vec![]).is_err());
    let leftovers: Vec<_> = fs::read_dir(v.layers_dir()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(leftovers.is_empty(), "failed writes must not leave staged files: {leftovers:?}");
}

#[test]
fn layers_are_immutable_and_files_are_owner_only() {
    let v = TestVault::new();
    v.write("L1", &[], vec![v.new_file("a", b"first")]);
    let before = fs::read(v.tar_path("L1")).unwrap();
    let again = write_layer_tar(&v.dir, &v.mk, "L1", vec![], "main", "m", "2026-11-08T00:00:00Z", vec![v.new_file("a", b"second")]);
    assert!(again.is_err());
    assert_eq!(fs::read(v.tar_path("L1")).unwrap(), before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [v.tar_path("L1"), v.idx_path("L1")] {
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Newly created layers directory must have 0o700 owner-only permissions
        assert_eq!(fs::metadata(v.layers_dir()).unwrap().permissions().mode() & 0o777, 0o700);
    }
}

#[test]
fn existing_blob_reference_is_zero_copy_and_validated() {
    let v = TestVault::new();
    let data = gen(3, CHUNK + 5);
    let l1 = v.write("L1", &[], vec![v.new_file("a/big.bin", &data)]);
    let orig = find(&l1, "a/big.bin").clone();

    let mut moved = orig.clone();
    moved.path = "b/big.bin".into();
    moved.mode = 0o600; // metadata-only change
    let l2 = v.write("L2", &["L1"], vec![
        NewLayerItem::ExistingBlobFile { entry: moved },
        v.whiteout("a/big.bin"),
    ]);
    // No payload bytes in the new tar: only the meta entry (+ end blocks).
    assert!(fs::metadata(v.tar_path("L2")).unwrap().len() < 4096);
    let e = find(&l2, "b/big.bin");
    assert_eq!(e.blob_layer_id, "L1");
    assert_eq!(v.reader().read_full_file(e).unwrap(), data);

    for corrupt in [
        |e: &mut tarfs_tar::LayerEntry| e.tar_offset += 512,
        |e: &mut tarfs_tar::LayerEntry| e.tar_offset = 1 << 40,
        |e: &mut tarfs_tar::LayerEntry| e.blob_layer_id = "nope".into(),
        |e: &mut tarfs_tar::LayerEntry| e.blob_layer_id = "L2".into(),
        |e: &mut tarfs_tar::LayerEntry| e.file_id = [9; 16],
    ] {
        let mut bad = orig.clone();
        corrupt(&mut bad);
        let r = write_layer_tar(&v.dir, &v.mk, "L3", vec!["L1".into()], "main", "m", "2026-11-08T00:00:00Z",
            vec![NewLayerItem::ExistingBlobFile { entry: bad }]);
        assert!(r.is_err());
        assert!(!v.tar_path("L3").exists());
    }
    let mut buf = Vec::new();
    fs::File::open(v.tar_path("L2")).unwrap().read_to_end(&mut buf).unwrap();
    assert!(!buf.is_empty());
}

#[test]
fn ustar_file_size_bound_is_enforced() {
    let e = tarfs_tar::LayerEntry {
        path: "huge.bin".into(),
        kind: EntryKind::File,
        mode: 0o644,
        uid: 0,
        gid: 0,
        size: 9_000_000_000,
        mtime_sec: 1_700_000_000,
        blob_layer_id: "L1".into(),
        tar_offset: 512,
        tar_length: 9_000_000_000,
        file_id: [1u8; 16],
        blake3_hex: "00".repeat(32),
        symlink_target: None,
        xattrs: std::collections::HashMap::new(),
    };
    assert!(tarfs_tar::validate::validate_entry(&e).is_err());
}

#[test]
fn concurrent_no_replace_commits_reject_collisions_atomically() {
    let v = TestVault::new();
    let thread_count = 8;
    let mut handles = Vec::new();
    let dir = v.dir.clone();
    let mk = v.mk.clone();
    let tmp_path = v.tmp.path().to_path_buf();

    for t in 0..thread_count {
        let dir = dir.clone();
        let mk = mk.clone();
        let tmp_path = tmp_path.clone();
        handles.push(std::thread::spawn(move || {
            let src = tmp_path.join(format!("file_{t}.txt"));
            fs::write(&src, format!("payload from thread {t}").as_bytes()).unwrap();
            write_layer_tar(
                &dir,
                &mk,
                "L_concurrent",
                vec![],
                "main",
                "concurrent test",
                "2026-11-08T00:00:00Z",
                vec![NewLayerItem::NewFile {
                    path: "shared.txt".into(),
                    mode: 0o644,
                    uid: 501,
                    gid: 20,
                    mtime_sec: 1_700_000_000,
                    source_path: src,
                    xattrs: std::collections::HashMap::new(),
                }],
            )
        }));
    }

    let mut successes = 0;
    let mut failures = 0;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => successes += 1,
            Err(_) => failures += 1,
        }
    }

    assert_eq!(successes, 1, "exactly one writer must commit the layer");
    assert_eq!(failures, thread_count - 1, "all other concurrent writers must be rejected");

    // The committed layer must be readable and valid
    let r = v.reader();
    let idx = tarfs_tar::load_layer_index(&v.dir, &v.mk, "L_concurrent").unwrap();
    assert_eq!(idx.entries.len(), 1);
    let content = r.read_full_file(&idx.entries[0]).unwrap();
    assert!(content.starts_with(b"payload from thread "));
}

#[test]
fn create_dir_all_private_enforces_permissions_and_propagates_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let caller_parent = tmp.path().join("caller_shared");
    fs::create_dir(&caller_parent).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Caller parent has 0o755 permissions
        fs::set_permissions(&caller_parent, fs::Permissions::from_mode(0o755)).unwrap();

        // Create nested TarFS directories inside caller_parent
        let nested_tarfs_dir = caller_parent.join("vault/layers/sub");
        tarfs_tar::fsutil::create_dir_all_private(&nested_tarfs_dir).unwrap();

        // Caller parent's permissions MUST remain intact (0o755) and NOT be mutated to 0o700
        assert_eq!(fs::metadata(&caller_parent).unwrap().permissions().mode() & 0o777, 0o755);

        // Every newly created directory must have 0o700 owner-only permissions
        assert_eq!(fs::metadata(caller_parent.join("vault")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(caller_parent.join("vault/layers")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&nested_tarfs_dir).unwrap().permissions().mode() & 0o777, 0o700);

        // Permission failure propagation: if parent is read-only, create_dir_all_private must fail
        let ro_parent = tmp.path().join("ro_parent");
        fs::create_dir(&ro_parent).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o500)).unwrap();
        let fail_res = tarfs_tar::fsutil::create_dir_all_private(&ro_parent.join("denied_child"));
        assert!(fail_res.is_err(), "must propagate error when parent is read-only");
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn hard_link_no_replace_fallback_behavior_and_cleanup_failure_reporting() {
    let tmp = tempfile::tempdir().unwrap();
    let staging_file = tmp.path().join("file.staged");
    let final_file = tmp.path().join("file.committed");

    fs::write(&staging_file, b"sample content").unwrap();

    // 1. Successful commit links final_file and cleans up staging_file
    tarfs_tar::hard_link_no_replace(&staging_file, &final_file).unwrap();
    assert!(final_file.exists());
    assert!(!staging_file.exists());
    assert_eq!(fs::read(&final_file).unwrap(), b"sample content");

    // 2. Collision rejection: refuses to overwrite existing destination
    let staging_file2 = tmp.path().join("file2.staged");
    fs::write(&staging_file2, b"colliding content").unwrap();
    let err = tarfs_tar::hard_link_no_replace(&staging_file2, &final_file).unwrap_err();
    assert!(err.to_string().contains("Refusing to overwrite existing file"));
    assert!(staging_file2.exists(), "staging file preserved on collision");
    assert_eq!(fs::read(&final_file).unwrap(), b"sample content", "destination unmodified");

    // 3. Staging cleanup failure is reported without swallowing, preserving committed destination
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_staging_dir = tmp.path().join("ro_staging");
        fs::create_dir(&ro_staging_dir).unwrap();
        let staging_file3 = ro_staging_dir.join("file3.staged");
        let final_file3 = tmp.path().join("file3.committed");
        fs::write(&staging_file3, b"content under read only parent").unwrap();

        // Make staging directory read-only so hard_link succeeds but unlinking staging_file3 fails
        fs::set_permissions(&ro_staging_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let cleanup_err = tarfs_tar::hard_link_no_replace(&staging_file3, &final_file3).unwrap_err();
        assert!(
            cleanup_err.to_string().contains("failed to remove staging file"),
            "error must report cleanup failure: {cleanup_err}"
        );
        // Destination was committed and intact
        assert!(final_file3.exists());
        assert_eq!(fs::read(&final_file3).unwrap(), b"content under read only parent");

        // Clean up permissions for tempdir removal
        fs::set_permissions(&ro_staging_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
