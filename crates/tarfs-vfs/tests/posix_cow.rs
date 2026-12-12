//! Integration tests for POSIX VFS operations, Full-File Copy-on-Write (`upper/`),
//! Zero-Copy Renames, Symlinks, Permissions, and WAL Crash-Recovery.
#![allow(clippy::disallowed_methods)]

use std::fs;
use tarfs_crypto::keychain::MemoryKeychain;
use tarfs_tar::EntryKind;
use tarfs_vfs::*;
use tarfs_vfs::provider::safe_remove_file;

/// Root bypasses POSIX permission checks, so tests that rely on chmod to inject
/// failures cannot observe them. Such tests skip when running as root.
fn running_as_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn setup_test_vault() -> (tempfile::TempDir, std::sync::Arc<VaultManager>) {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mem_kc = MemoryKeychain::new();
    let mgr = VaultManager::init_vault(
        vault_dir,
        cache_dir,
        "test-passphrase",
        Some(("kc-slot", "test_keychain", &mem_kc)),
    )
    .unwrap();
    (tmp, mgr)
}

#[test]
fn test_posix_create_read_write_append_truncate() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    // 1. Create file and initial write
    let initial_data = b"Hello, TarFS POSIX Engine!";
    view.write_full_file("test.txt", initial_data).unwrap();
    let attr = view.getattr("test.txt").unwrap();
    assert_eq!(attr.size, initial_data.len() as u64);
    assert_eq!(attr.status, FileSyncStatus::DirtyAdded);

    // 2. Read with offset and size boundaries
    let read_all = view.read("test.txt", 0, 1024).unwrap();
    assert_eq!(read_all, initial_data);

    let read_slice = view.read("test.txt", 7, 5).unwrap();
    assert_eq!(read_slice, b"TarFS");

    let read_eof = view.read("test.txt", 1000, 10).unwrap();
    assert!(read_eof.is_empty());

    let read_zero_size = view.read("test.txt", 0, 0).unwrap();
    assert!(read_zero_size.is_empty());

    // 3. Append to file
    let append_data = b" Appended bytes.";
    view.write("test.txt", initial_data.len() as u64, append_data)
        .unwrap();
    let total_data = view.read("test.txt", 0, 1024).unwrap();
    assert_eq!(
        total_data,
        b"Hello, TarFS POSIX Engine! Appended bytes."
    );

    // 4. Truncate to smaller size
    view.truncate("test.txt", 5).unwrap();
    assert_eq!(view.getattr("test.txt").unwrap().size, 5);
    assert_eq!(view.read("test.txt", 0, 1024).unwrap(), b"Hello");

    // 5. Truncate to larger size (zeros)
    view.truncate("test.txt", 10).unwrap();
    assert_eq!(view.getattr("test.txt").unwrap().size, 10);
    let padded = view.read("test.txt", 0, 1024).unwrap();
    assert_eq!(&padded[..5], b"Hello");
    assert_eq!(&padded[5..10], &[0u8; 5]);

    // 6. Truncate to 0
    view.truncate("test.txt", 0).unwrap();
    assert_eq!(view.getattr("test.txt").unwrap().size, 0);
    assert!(view.read("test.txt", 0, 1024).unwrap().is_empty());
}

#[test]
fn test_full_file_cow_on_first_write() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    let payload = b"Original Immutable Layer 1 Bytes";
    view.write_full_file("archive/data.bin", payload).unwrap();
    let snap1 = view.snapshot("Snapshot 1", false).unwrap();

    let attr_clean = view.getattr("archive/data.bin").unwrap();
    assert_eq!(attr_clean.status, FileSyncStatus::Clean);
    assert_eq!(attr_clean.blob_layer_id, Some(snap1.layer_id.clone()));

    // Writing to unmodified lower file triggers Full-File Copy-Up to upper/
    view.write("archive/data.bin", 0, b"Modified").unwrap();

    let attr_dirty = view.getattr("archive/data.bin").unwrap();
    assert_eq!(attr_dirty.status, FileSyncStatus::DirtyModified);
    assert_eq!(attr_dirty.blob_layer_id, None);

    let read_back = view.read("archive/data.bin", 0, 1024).unwrap();
    assert_eq!(&read_back[..8], b"Modified");
    assert_eq!(&read_back[8..], &payload[8..]);

    // Lower layer in tar is unchanged
    let snap2 = view.snapshot("Snapshot 2", false).unwrap();
    assert_ne!(snap1.layer_id, snap2.layer_id);
}

#[test]
fn test_posix_unlink_and_rmdir() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    // 1. Unlink newly staged upper-only file
    view.write_full_file("temp.txt", b"temporary").unwrap();
    assert!(view.getattr("temp.txt").is_ok());
    view.unlink("temp.txt").unwrap();
    assert!(view.getattr("temp.txt").is_err());
    assert_eq!(view.dirty_count(), 0);

    // 2. Unlink lower-layer file (creates Whiteout)
    view.write_full_file("lower.txt", b"committed").unwrap();
    view.snapshot("Commit lower file", false).unwrap();
    assert_eq!(view.getattr("lower.txt").unwrap().status, FileSyncStatus::Clean);

    view.unlink("lower.txt").unwrap();
    assert!(view.getattr("lower.txt").is_err());
    let readdir = view.readdir("").unwrap();
    assert!(!readdir.iter().any(|a| a.name == "lower.txt"));

    // 3. Unlink non-existent file returns error
    assert!(view.unlink("nonexistent_file.txt").is_err());

    // 4. Directory operations: rmdir
    view.mkdir("empty_dir", 0o755).unwrap();
    assert!(view.getattr("empty_dir").is_ok());
    view.rmdir("empty_dir").unwrap();
    assert!(view.getattr("empty_dir").is_err());

    // 5. rmdir on non-empty directory fails ENOTEMPTY
    view.mkdir("parent_dir", 0o755).unwrap();
    view.write_full_file("parent_dir/child.txt", b"child").unwrap();
    assert!(view.rmdir("parent_dir").is_err());

    // 6. rmdir on regular file fails ENOTDIR
    assert!(view.rmdir("parent_dir/child.txt").is_err());

    // 7. rmdir lower-layer directory after child is deleted
    view.snapshot("Commit parent_dir and child", false).unwrap();
    view.unlink("parent_dir/child.txt").unwrap();
    view.rmdir("parent_dir").unwrap();
    assert!(view.getattr("parent_dir").is_err());
}

#[test]
fn test_zero_copy_rename_and_upper_rename() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    let large_video = vec![0xABu8; 1024 * 1024]; // 1 MiB
    view.write_full_file("videos/mov.raw", &large_video).unwrap();
    let snap1 = view.snapshot("Add large video", false).unwrap();

    // Zero-copy rename: mv videos/mov.raw -> media/films/mov.raw
    view.rename("videos/mov.raw", "media/films/mov.raw").unwrap();

    let film_attr = view.getattr("media/films/mov.raw").unwrap();
    assert_eq!(film_attr.status, FileSyncStatus::DirtyMetadata);
    assert_eq!(film_attr.blob_layer_id, Some(snap1.layer_id.clone()));
    assert_eq!(film_attr.size, 1024 * 1024);

    // Old location is gone
    assert!(view.getattr("videos/mov.raw").is_err());

    // New snapshot retains zero data copy
    let _snap2 = view.snapshot("Zero-copy rename commit", false).unwrap();
    let film_attr_after = view.getattr("media/films/mov.raw").unwrap();
    assert_eq!(film_attr_after.blob_layer_id, Some(snap1.layer_id));
    assert_eq!(
        view.read("media/films/mov.raw", 0, 10).unwrap(),
        &large_video[..10]
    );

    // Rename upper staged file
    view.write_full_file("draft.txt", b"draft content").unwrap();
    view.rename("draft.txt", "final.txt").unwrap();
    assert!(view.getattr("draft.txt").is_err());
    assert_eq!(view.read("final.txt", 0, 100).unwrap(), b"draft content");

    // Overwrite existing file via rename
    view.write_full_file("src.txt", b"src content").unwrap();
    view.write_full_file("dst.txt", b"old content").unwrap();
    view.rename("src.txt", "dst.txt").unwrap();
    assert_eq!(view.read("dst.txt", 0, 100).unwrap(), b"src content");

    // Rename non-existent returns error
    assert!(view.rename("ghost.txt", "dst.txt").is_err());
}

#[test]
fn test_symlink_and_readlink() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("target_file.txt", b"target payload").unwrap();
    let sym_attr = view.symlink("target_file.txt", "link.lnk").unwrap();
    assert_eq!(sym_attr.kind, EntryKind::Symlink);

    // readlink from dirty upper
    let target = view.readlink("link.lnk").unwrap();
    assert_eq!(target, "target_file.txt");

    // readlink on regular file returns error
    assert!(view.readlink("target_file.txt").is_err());

    // Snapshot symlink
    let _snap = view.snapshot("Snapshot with symlink", false).unwrap();
    let attr_clean = view.getattr("link.lnk").unwrap();
    assert_eq!(attr_clean.kind, EntryKind::Symlink);
    assert_eq!(attr_clean.status, FileSyncStatus::Clean);

    // readlink from lower snapshot
    let target_lower = view.readlink("link.lnk").unwrap();
    assert_eq!(target_lower, "target_file.txt");

    // Symlink over existing file fails EEXIST
    assert!(view.symlink("other.txt", "target_file.txt").is_err());
}

#[test]
fn test_chmod_chown_metadata_only() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("script.sh", b"#!/bin/sh\necho hi\n").unwrap();
    let snap1 = view.snapshot("Commit script", false).unwrap();

    // chmod 0o755 on lower file promotes to DirtyMetadata without copying bytes
    view.chmod("script.sh", 0o755).unwrap();
    let attr_mod = view.getattr("script.sh").unwrap();
    assert_eq!(attr_mod.mode, 0o755);
    assert_eq!(attr_mod.status, FileSyncStatus::DirtyMetadata);
    assert_eq!(attr_mod.blob_layer_id, Some(snap1.layer_id.clone()));

    // chown
    view.chown("script.sh", 1000, 1000).unwrap();
    let attr_own = view.getattr("script.sh").unwrap();
    assert_eq!(attr_own.uid, 1000);
    assert_eq!(attr_own.gid, 1000);

    // Snapshot preserves updated metadata
    view.snapshot("Update script permissions", false).unwrap();
    let attr_saved = view.getattr("script.sh").unwrap();
    assert_eq!(attr_saved.mode, 0o755);
    assert_eq!(attr_saved.uid, 1000);
    assert_eq!(attr_saved.blob_layer_id, Some(snap1.layer_id));
}

#[test]
fn test_custom_and_virtual_xattrs() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("doc.txt", b"Document content").unwrap();

    // 1. Virtual xattrs
    let status_xattr = view.getxattr("doc.txt", "user.tarfs.status").unwrap();
    assert_eq!(status_xattr, b"dirty_added");

    let view_xattr = view.getxattr("doc.txt", "user.tarfs.view").unwrap();
    assert_eq!(view_xattr, b"main");

    // 2. Custom user xattr
    view.setxattr("doc.txt", "user.checksum", b"sha256-abc123").unwrap();
    let custom_val = view.getxattr("doc.txt", "user.checksum").unwrap();
    assert_eq!(custom_val, b"sha256-abc123");

    let xattrs = view.listxattr("doc.txt").unwrap();
    assert!(xattrs.contains(&"user.checksum".to_string()));
    assert!(xattrs.contains(&"user.tarfs.status".to_string()));

    // 3. Custom xattr persists across snapshot
    view.snapshot("Commit doc with xattr", false).unwrap();
    let clean_custom = view.getxattr("doc.txt", "user.checksum").unwrap();
    assert_eq!(clean_custom, b"sha256-abc123");

    // 4. Remove custom xattr
    view.removexattr("doc.txt", "user.checksum").unwrap();
    assert!(view.getxattr("doc.txt", "user.checksum").is_err());

    // 5. System xattrs cannot be removed
    assert!(view.removexattr("doc.txt", "user.tarfs.status").is_err());
}

#[test]
fn test_path_validation_and_virtual_isolation() {
    let (_tmp, mgr) = setup_test_vault();
    let view = mgr.open_view("main").unwrap();

    // Path traversal rejected
    assert!(view.write_full_file("../escape.txt", b"evil").is_err());
    assert!(view.write_full_file("sub/../../escape.txt", b"evil").is_err());
    assert!(view.read("../escape.txt", 0, 10).is_err());
    assert!(view.mkdir("../escape_dir", 0o755).is_err());
    assert!(view.unlink("../escape.txt").is_err());
    assert!(view.rename("test.txt", "../dest.txt").is_err());

    // Virtual namespace .tarfs protection
    assert!(view.write_full_file(".tarfs/test.txt", b"evil").is_err());
    assert!(view.mkdir(".tarfs/sub", 0o755).is_err());
    assert!(view.unlink(".tarfs/status.json").is_err());
    assert!(view.rename(".tarfs/ctl", "other_ctl").is_err());
    assert!(view.symlink("target", ".tarfs/symlink").is_err());
}

#[test]
fn test_cloned_view_isolation() {
    let (_tmp, mgr) = setup_test_vault();
    let main = mgr.open_view("main").unwrap();

    main.write_full_file("common.txt", b"v1 common").unwrap();
    main.snapshot("Base common commit", false).unwrap();

    // Clone view
    let laptop = mgr.clone_view("main", "laptop").unwrap();

    // Edit in laptop
    laptop.write_full_file("common.txt", b"v2 from laptop").unwrap();
    laptop.write_full_file("laptop_only.txt", b"laptop private").unwrap();

    // Main is completely isolated and unmodified
    assert_eq!(main.read("common.txt", 0, 100).unwrap(), b"v1 common");
    assert!(main.getattr("laptop_only.txt").is_err());

    // Unlink in main does not affect laptop
    main.write_full_file("main_only.txt", b"main file").unwrap();
    main.snapshot("Commit main file", false).unwrap();
    main.unlink("main_only.txt").unwrap();

    assert!(main.getattr("main_only.txt").is_err());
}

#[test]
fn test_wal_crash_recovery_on_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    {
        let mgr = VaultManager::init_vault(
            vault_dir.clone(),
            cache_dir.clone(),
            "pass",
            None,
        )
        .unwrap();
        let main = mgr.open_view("main").unwrap();

        main.write_full_file("crash_test.txt", b"Dirty uncommitted payload")
            .unwrap();
        main.mkdir("staged_dir", 0o755).unwrap();
        main.write_full_file("staged_dir/sub.txt", b"Sub payload")
            .unwrap();

        assert_eq!(main.dirty_count(), 3);
        // Process terminates / drops without taking a snapshot
    }

    // Reopen vault from scratch
    let mgr2 = VaultManager::open_with_passphrase(vault_dir, cache_dir, "pass").unwrap();
    let main2 = mgr2.open_view("main").unwrap();

    assert_eq!(main2.dirty_count(), 3);
    assert_eq!(
        main2.read("crash_test.txt", 0, 100).unwrap(),
        b"Dirty uncommitted payload"
    );
    assert_eq!(
        main2.read("staged_dir/sub.txt", 0, 100).unwrap(),
        b"Sub payload"
    );
    assert_eq!(
        main2.getattr("crash_test.txt").unwrap().status,
        FileSyncStatus::DirtyAdded
    );
}

#[test]
fn test_vfs_open_file_handle_pins_backing_layer_against_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "passphrase123",
        None,
    )
    .unwrap();
    let view = mgr.open_view("main").unwrap();

    // 1. Initially write a file into upper (staged)
    view.write_full_file("pinned.txt", b"Hello from lower layer payload")
        .unwrap();

    // Opening an upper/staged file returns None (not backed by a lower layer in LayerCache)
    let staged_lease = view.open_file("pinned.txt").unwrap();
    assert!(staged_lease.is_none());

    // 2. Commit a snapshot to create a lower layer
    let snap = view.snapshot("commit 1", false).unwrap();
    let layer_id = snap.layer_id;

    // Read through VFS to warm the cache
    let data = view.read("pinned.txt", 0, 100).unwrap();
    assert_eq!(data, b"Hello from lower layer payload");

    let cache = mgr.layer_cache().expect("cache must be wired into VaultManager");
    assert!(cache.layer_tar_path(&layer_id).exists(), "tar must be cached");
    assert!(cache.layer_ranges_path(&layer_id).exists(), "ranges manifest must be cached");
    cache.mark_remotely_durable(&layer_id).unwrap();

    // 3. Open the file handle through VFS -> acquires a LayerHandleGuard pinning the backing layer
    let lease = view.open_file("pinned.txt").unwrap().expect("must acquire lease for lower layer file");
    assert_eq!(lease.layer_id(), layer_id);
    assert!(cache.has_open_handles(&layer_id));

    // 4. Attempting to evict the layer while the file handle is open MUST fail
    let evict_err = cache.evict_layer(&layer_id, true).unwrap_err();
    assert!(
        evict_err.to_string().contains("active open file handles"),
        "eviction must be rejected while VFS open handle holds lease: {evict_err}"
    );
    assert!(cache.layer_tar_path(&layer_id).exists());
    assert!(cache.layer_ranges_path(&layer_id).exists());

    // 5. Dropping the open file handle lease releases the pin
    drop(lease);
    assert!(!cache.has_open_handles(&layer_id));

    // 6. Eviction now succeeds cleanly
    cache.evict_layer(&layer_id, true).unwrap();
    assert!(!cache.layer_tar_path(&layer_id).exists(), "tar must be evicted");
    assert!(!cache.layer_ranges_path(&layer_id).exists(), "ranges must be evicted");
}

#[test]
fn test_offline_view_opening_from_cached_head_and_indexes() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let passphrase = "vault_offline_secret";

    // Phase 1: Initialize vault online, write files, take snapshot, and warm cache for one file
    let layer_id = {
        let mgr = VaultManager::init_vault(
            vault_dir.clone(),
            cache_dir.clone(),
            passphrase,
            None,
        )
        .unwrap();
        let view = mgr.open_view("main").unwrap();

        view.write_full_file("cached.txt", b"Cached data content available offline").unwrap();
        view.write_full_file("uncached.txt", b"Uncached data not present offline").unwrap();

        let snap = view.snapshot("Online Snapshot 1", false).unwrap();
        let lid = snap.layer_id;

        // Warm cache for cached.txt
        let read = view.read("cached.txt", 0, 100).unwrap();
        assert_eq!(read, b"Cached data content available offline");

        // Verify metadata is cached
        let cache = mgr.layer_cache().unwrap();
        assert!(cache.load_cached_head(&mgr.header.unlock_with_passphrase(passphrase).unwrap(), "main").unwrap().is_some());
        assert!(cache.load_cached_index(&mgr.header.unlock_with_passphrase(passphrase).unwrap(), &lid).unwrap().is_some());
        lid
    };

    // Phase 2: Simulate total remote vault outage by completely removing vault_dir
    let unreachable_vault = tmp.path().join("vault_offline_isolated");
    fs::rename(&vault_dir, &unreachable_vault).unwrap();
    assert!(!vault_dir.exists(), "remote vault_dir is completely unreachable and deleted");

    // VaultManager::open_with_passphrase starts up offline solely from local cache_root metadata!
    let reopened_mgr = VaultManager::open_with_passphrase(
        vault_dir.clone(),
        cache_dir.clone(),
        passphrase,
    )
    .expect("must start up offline using cached vault header in metadata cache");
    assert!(reopened_mgr.tar_reader().is_offline());

    // Opening view offline succeeds by loading verified cached head and cached layer indexes!
    let offline_view = reopened_mgr.open_view("main").expect("must open view offline from cached metadata");
    assert_eq!(offline_view.head_layer_id().as_deref(), Some(layer_id.as_str()));

    // Reading cached file offline succeeds
    let offline_data = offline_view.read("cached.txt", 0, 100).unwrap();
    assert_eq!(offline_data, b"Cached data content available offline");

    // Reading uncached file offline fails with explicit offline error
    let uncached_err = offline_view.read("uncached.txt", 0, 100).unwrap_err();
    assert!(uncached_err.to_string().contains("Offline: range") || uncached_err.to_string().contains("offline"));
}

#[test]
fn test_vault_manager_stale_cache_cleanup_integration() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "passphrase123",
        None,
    )
    .unwrap();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("f1.txt", b"Layer 1 data").unwrap();
    let snap1 = view.snapshot("Snapshot 1", false).unwrap();
    let _ = view.read("f1.txt", 0, 50).unwrap();

    let cache = mgr.layer_cache().unwrap();
    assert!(cache.layer_tar_path(&snap1.layer_id).exists());

    // 1. Fail-closed: offline cleanup must be rejected immediately
    mgr.tar_reader().set_offline(true);
    let offline_err = mgr.cleanup_stale_cache(true).unwrap_err();
    assert!(offline_err.to_string().contains("offline"));
    mgr.tar_reader().set_offline(false);

    // 2. Fail-closed: unconfirmed remote durability (remotely_durable=false) must be rejected
    let undurable_err = mgr.cleanup_stale_cache(false).unwrap_err();
    assert!(undurable_err.to_string().contains("durability"));

    // 3. Inject an unreferenced layer in local cache, but simulate it is NOT yet durable in remote vault
    cache.write_range("L_unsynced", 0, &[8, 8, 8]).unwrap();
    // Because L_unsynced does not exist in vault_dir/layers/, cleanup must NOT evict it
    let evicted_unsynced = mgr.cleanup_stale_cache(true).unwrap();
    assert_eq!(evicted_unsynced, 0, "unsynced layer must not be evicted");
    assert!(cache.is_range_present("L_unsynced", 0, 3));

    // 4. Inject a stale orphan layer that IS durable in remote vault
    cache.write_range("L_stale_orphan", 0, &[9, 9, 9]).unwrap();
    // Register provider-confirmed remote durability through provider verification
    let provider = MockRemoteStorageProvider::new("cloud-mock");
    provider.upload_layer("L_stale_orphan", &[9, 9, 9], &[0; 32]).unwrap();
    mgr.register_layer_remote_durability("L_stale_orphan", &provider).unwrap();

    // Pin L_stale_orphan with an open handle
    let handle = cache.acquire_handle("L_stale_orphan").unwrap();

    // Run cleanup through VaultManager: pinned layer is preserved
    let evicted = mgr.cleanup_stale_cache(true).unwrap();
    assert_eq!(evicted, 0, "stale layer is pinned by active handle and must not be evicted");
    assert!(cache.is_range_present("L_stale_orphan", 0, 3));
    assert!(cache.layer_tar_path(&snap1.layer_id).exists());

    // Drop handle and rerun cleanup: L_stale_orphan is now evicted
    drop(handle);
    let evicted2 = mgr.cleanup_stale_cache(true).unwrap();
    assert_eq!(evicted2, 1, "stale layer should now be evicted");
    assert!(!cache.is_range_present("L_stale_orphan", 0, 3));
    assert!(cache.layer_tar_path(&snap1.layer_id).exists(), "active layer is preserved");
    assert!(cache.is_range_present("L_unsynced", 0, 3), "unsynced local layer remains protected");
}

#[test]
fn test_remote_provider_durable_upload_acknowledgement_and_eviction_integration() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "provider_pass_123",
        None,
    )
    .unwrap();

    let provider = std::sync::Arc::new(MockRemoteStorageProvider::new("cloud-drive"));
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();

    // 1. Stage dirty changes in upper CoW
    view.write_full_file("doc.txt", b"Cloud content 12345").unwrap();

    // 2. Simulate network / upload failure
    provider.set_fail_uploads(true);
    let snap_fail = view.snapshot("Failed upload attempt", false);
    assert!(snap_fail.is_err(), "snapshot must fail when provider upload fails");

    // Head must not have advanced to any new layer
    let head_before = view.head_layer_id();

    // 3. Re-enable network / provider upload
    provider.set_fail_uploads(false);
    let snap_ok = view.snapshot("Successful durable snapshot", false).unwrap();
    let new_layer_id = snap_ok.layer_id;

    assert_ne!(head_before, Some(new_layer_id.clone()));
    assert_eq!(view.head_layer_id(), Some(new_layer_id.clone()));

    // 4. Provider MUST have durably received and acknowledged the layer and published the view head
    assert!(provider.has_layer(&new_layer_id));
    assert!(provider.verify_remote_durability(&new_layer_id).unwrap());
    assert!(provider.get_view_head("main").unwrap().is_some(), "view head must be published to provider");

    // 5. Cache MUST now reflect provider-confirmed remote durability
    let cache = mgr.layer_cache().unwrap();
    assert!(cache.is_remotely_durable(&new_layer_id));

    // 6. Read through cache
    let data = view.read("doc.txt", 0, 19).unwrap();
    assert_eq!(data, b"Cloud content 12345");
    assert!(cache.layer_tar_path(&new_layer_id).exists());

    // 7. Verify eviction succeeds because the layer has provider-confirmed remote durability
    cache.evict_layer(&new_layer_id, true).unwrap();
    assert!(!cache.layer_tar_path(&new_layer_id).exists());
}

#[test]
fn test_filesystem_remote_provider_multi_device_sync_and_streaming() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("cloud_storage_provider");
    // The shared root is declared to be the durable remote (e.g. network volume).
    let provider = std::sync::Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone()).with_confirmed_durability(true)
    );

    let passphrase = "shared_vault_passphrase_456";

    // --- Device A: Initial writer ---
    let vault_a = tmp.path().join("device_a_vault");
    let cache_a = tmp.path().join("device_a_cache");

    let mgr_a = VaultManager::init_vault(
        vault_a.clone(),
        cache_a.clone(),
        passphrase,
        None,
    )
    .unwrap();
    mgr_a.set_remote_provider(provider.clone());

    let view_a = mgr_a.open_view("main").unwrap();
    // Write 256 KiB file to exercise bounded chunk streaming upload
    let large_payload = vec![0x42u8; 256 * 1024];
    view_a.write_full_file("large.bin", &large_payload).unwrap();
    view_a.write_full_file("notes.txt", b"Device A written notes").unwrap();

    let snap_a = view_a.snapshot("Device A snapshot", false).unwrap();
    let layer_id = snap_a.layer_id;

    // Verify remote provider has durably stored files under remote_dir
    assert!(provider.verify_remote_durability(&layer_id).unwrap());
    assert!(remote_dir.join("layers").join(format!("{layer_id}.tar")).exists());
    assert!(remote_dir.join("layers").join(format!("{layer_id}.idx.enc")).exists());
    assert!(remote_dir.join("heads").join("main").join(format!("{layer_id}.head")).exists());

    // Verify no stray staging files left behind
    for entry in fs::read_dir(remote_dir.join("layers")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp."), "no staging temp file should remain in layers");
    }

    // Verify Device A cache durability and eviction
    let cache_a_ref = mgr_a.layer_cache().unwrap();
    assert!(cache_a_ref.is_remotely_durable(&layer_id));

    // --- Device B: Second device syncing solely from remote provider ---
    // Device B has an independent local vault and cache directory, with NO access to Device A's private vault
    let vault_b = tmp.path().join("device_b_vault");
    let cache_b = tmp.path().join("device_b_cache");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();

    // Copy vault header (tarfs.vault) to Device B as happens during initial vault clone/pairing
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();

    let mgr_b = VaultManager::open_with_passphrase(
        vault_b.clone(),
        cache_b.clone(),
        passphrase,
    )
    .unwrap();
    mgr_b.set_remote_provider(provider.clone());

    // Device B opens "main": automatically pulls published head and layer metadata from provider!
    let view_b = mgr_b.open_view("main").expect("Device B must open view pulled from remote provider");
    assert_eq!(view_b.head_layer_id().as_deref(), Some(layer_id.as_str()));

    // Device B reads the files written by Device A
    let read_notes = view_b.read("notes.txt", 0, 22).unwrap();
    assert_eq!(read_notes, b"Device A written notes");

    let read_large = view_b.read("large.bin", 0, 256 * 1024).unwrap();
    assert_eq!(read_large, large_payload);

    // Verify Device B's cache registered provider durability and can evict cleanly
    let cache_b_ref = mgr_b.layer_cache().unwrap();
    assert!(cache_b_ref.is_remotely_durable(&layer_id));
    cache_b_ref.evict_layer(&layer_id, true).expect("Device B must be able to evict provider-confirmed layer");
    assert!(!cache_b_ref.layer_tar_path(&layer_id).exists());

    // Verify provider's remote copy remains intact
    assert!(provider.verify_remote_durability(&layer_id).unwrap());
}

#[test]
fn test_remote_streaming_bounded_memory_and_bdp_buffer_sizing() {
    // 1. Verify default BDP buffer size is 2 MiB
    assert_eq!(provider::DEFAULT_STREAM_BUFFER_SIZE, 2 * 1024 * 1024);

    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("cloud_bdp_provider");

    // 2. Verify buffer size clamping bounds [64 KiB, 16 MiB]
    let prov_underflow = FilesystemRemoteStorageProvider::new(&remote_dir).with_buffer_size(1024);
    assert_eq!(prov_underflow.buffer_size(), provider::MIN_STREAM_BUFFER_SIZE);

    let prov_overflow = FilesystemRemoteStorageProvider::new(&remote_dir).with_buffer_size(100 * 1024 * 1024);
    assert_eq!(prov_overflow.buffer_size(), provider::MAX_STREAM_BUFFER_SIZE);

    // 3. Configure provider with 1 MiB BDP buffer
    let provider = std::sync::Arc::new(
        FilesystemRemoteStorageProvider::new(&remote_dir).with_buffer_size(1024 * 1024)
    );
    assert_eq!(provider.buffer_size(), 1024 * 1024);

    // 4. Stream 3 MiB snapshot: exercises 3 streaming chunk iterations through 1 MiB buffer
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    let payload = vec![0x37u8; 3 * 1024 * 1024];
    view.write_full_file("streamed_large.dat", &payload).unwrap();

    let snap = view.snapshot("3 MiB streaming snapshot", false).unwrap();
    assert!(provider.verify_remote_durability(&snap.layer_id).unwrap());

    // 5. Read back from stream provider to verify exact byte-for-byte fidelity across chunks
    let mut downloaded = Vec::new();
    let found = provider.get_layer_tar_stream(&snap.layer_id, &mut downloaded).unwrap();
    assert!(found);
    assert!(downloaded.len() > 3 * 1024 * 1024);
}

#[test]
fn test_filesystem_remote_provider_partial_layer_commit_recovery_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("cloud_partial_commit_provider");
    let provider = FilesystemRemoteStorageProvider::new(&remote_dir);

    let layer_id = "20261110000000_partial1";
    let layers_dir = remote_dir.join("layers");
    std::fs::create_dir_all(&layers_dir).unwrap();

    let final_tar = layers_dir.join(format!("{layer_id}.tar"));
    let final_idx = layers_dir.join(format!("{layer_id}.idx.enc"));

    // 1. Simulate a prior crash after final_tar was committed but before final_idx was committed
    std::fs::write(&final_tar, b"orphaned incomplete tar from simulated crash").unwrap();
    assert!(final_tar.exists());
    assert!(!final_idx.exists());

    // 2. verify_remote_durability must fail-closed (return false) for an incomplete pair
    assert!(!provider.verify_remote_durability(layer_id).unwrap());

    // 3. Retry upload of the layer: provider must safely identify and repair the incomplete pair,
    // succeeding instead of colliding with AlreadyExists
    let valid_tar = b"valid complete tar payload";
    let valid_idx = b"valid complete idx payload";
    provider.upload_layer(layer_id, valid_tar, valid_idx)
        .expect("Retry must cleanly recover and repair incomplete unpublished layer pair");

    assert!(provider.verify_remote_durability(layer_id).unwrap());
    assert_eq!(std::fs::read(&final_tar).unwrap(), valid_tar);
    assert_eq!(std::fs::read(&final_idx).unwrap(), valid_idx);

    // 4. Test atomic rollback on mock provider when failure injection triggers at the second commit
    let mock = MockRemoteStorageProvider::new("mock-rollback");
    mock.set_fail_at_second_commit(true);

    let res = mock.upload_layer("20261110000000_partial2", valid_tar, valid_idx);
    assert!(res.is_err(), "Must report error when second commit fails");
    assert!(!mock.has_layer("20261110000000_partial2"), "Must not leave partial layer marked durable");
    assert!(mock.get_layer_tar("20261110000000_partial2").is_none(), "Must not leave orphaned tar in storage");
}

#[test]
fn test_zero_local_tar_stream_mode_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("cloud_stream_remote");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    // 1. Initialize vault and enable zero-local-tar stream mode
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "stream-secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    mgr.set_stream_mode(true);

    let view = mgr.open_view("main").unwrap();
    assert!(view.is_stream_mode());

    // 2. Write files and take snapshot in stream mode
    view.write_full_file("greeting.txt", b"Hello from stream mode!").unwrap();
    let binary_data = vec![0x42u8; 128 * 1024]; // 128 KiB -> 2 chunks
    view.write_full_file("binary.dat", &binary_data).unwrap();

    let snap = view.snapshot("Stream mode zero-tar snapshot", false).unwrap();
    let layer_id = snap.layer_id;

    // 3. Verify provider has both .tar and .idx.enc committed durably
    assert!(provider.verify_remote_durability(&layer_id).unwrap());
    assert!(remote_dir.join("layers").join(format!("{layer_id}.tar")).exists());
    assert!(remote_dir.join("layers").join(format!("{layer_id}.idx.enc")).exists());

    // 4. In stream mode, verify local disk holds ONLY metadata:
    // Local vault_dir/layers/<layer_id>.idx.enc MUST exist
    assert!(vault_dir.join("layers").join(format!("{layer_id}.idx.enc")).exists());
    // Local vault_dir/layers/<layer_id>.tar MUST NOT exist!
    assert!(!vault_dir.join("layers").join(format!("{layer_id}.tar")).exists());
    // Local cache_dir/layers MUST NOT contain any .tar or .ranges files!
    let cache_layers_dir = cache_dir.join("layers");
    if cache_layers_dir.exists() {
        for entry in std::fs::read_dir(&cache_layers_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tar"), "Unexpected local .tar file in stream mode: {name}");
            assert!(!name.ends_with(".ranges"), "Unexpected local .ranges file in stream mode: {name}");
        }
    }

    // 5. On-demand range read: enable chunk cache (disabled by default for local mounts) and
    //    read chunk through provider range reader into in-memory LRU cache
    view.tar_reader().set_chunk_cache_enabled(true);
    let read_binary = view.read("binary.dat", 0, 128 * 1024).unwrap();
    assert_eq!(read_binary, binary_data);

    // Verify local disk still contains ZERO .tar and ZERO .ranges files
    assert!(!vault_dir.join("layers").join(format!("{layer_id}.tar")).exists());
    if cache_layers_dir.exists() {
        for entry in std::fs::read_dir(&cache_layers_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tar"));
            assert!(!name.ends_with(".ranges"));
        }
    }

    // 6. Test offline behavior:
    // Mark reader offline
    view.tar_reader().set_offline(true);
    // Reads for already cached chunks in LRU succeed
    let cached_read = view.read("binary.dat", 0, 10).unwrap();
    assert_eq!(cached_read, vec![0x42u8; 10]);

    // Clear chunk cache to simulate cold read while offline
    view.tar_reader().clear_cache();
    let uncached_err = view.read("binary.dat", 0, 10);
    assert!(uncached_err.is_err(), "Uncached chunk read while offline in stream mode must fail");

    // Local CoW upper/ writes remain readable while offline
    view.tar_reader().set_offline(false);

    // 7. Multi-device sync in stream mode (Device B)
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    std::fs::create_dir_all(&vault_b).unwrap();
    std::fs::create_dir_all(&cache_b).unwrap();
    std::fs::copy(vault_dir.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();

    let mgr_b = VaultManager::open_with_passphrase(vault_b.clone(), cache_b.clone(), "stream-secret").unwrap();
    mgr_b.set_remote_provider(provider.clone());
    mgr_b.set_stream_mode(true);

    let view_b = mgr_b.open_view("main").expect("Device B must open view pulled from remote provider");
    assert!(view_b.is_stream_mode());

    // Verify Device B downloaded index metadata but ZERO .tar files
    assert!(vault_b.join("layers").join(format!("{layer_id}.idx.enc")).exists());
    assert!(!vault_b.join("layers").join(format!("{layer_id}.tar")).exists());

    // Device B reads file on demand from provider
    let read_b = view_b.read("greeting.txt", 0, 23).unwrap();
    assert_eq!(read_b, b"Hello from stream mode!");

    // Device B snapshots a modification in stream mode
    view_b.write_full_file("device_b.txt", b"Written on device B").unwrap();
    let snap_b = view_b.snapshot("Device B stream snapshot", false).unwrap();
    let layer_b = snap_b.layer_id;

    assert!(provider.verify_remote_durability(&layer_b).unwrap());
    assert!(!vault_b.join("layers").join(format!("{layer_b}.tar")).exists());
    assert!(vault_b.join("layers").join(format!("{layer_b}.idx.enc")).exists());
}

#[test]
fn test_remote_provider_append_only_head_preserves_sibling_tips() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote_storage");
    std::fs::create_dir_all(&remote_dir).unwrap();
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    // Device A initializes vault
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a.clone(), "sync-secret", None).unwrap();
    mgr_a.set_remote_provider(provider.clone());

    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("base.txt", b"Base content").unwrap();
    let snap_base = view_a.snapshot("Initial base commit", false).unwrap();
    let base_layer = snap_base.layer_id;

    // Device B pulls the view at base commit
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    std::fs::create_dir_all(&vault_b).unwrap();
    std::fs::create_dir_all(&cache_b).unwrap();
    std::fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b.clone(), cache_b.clone(), "sync-secret").unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let view_b = mgr_b.open_view("main").unwrap();
    assert_eq!(view_b.head_layer_id().unwrap(), base_layer);

    // Device A commits new change on main
    view_a.write_full_file("file_a.txt", b"Device A change").unwrap();
    let snap_a = view_a.snapshot("Device A commit", false).unwrap();
    assert!(snap_a.divergent_view.is_none());
    let head_a = snap_a.layer_id;

    // Device B (whose view head still points to base_layer) commits concurrent change offline,
    // then publishes its layer and sibling head to the append-only remote provider
    drop(view_b);
    drop(mgr_b);
    let mgr_b_off = VaultManager::open_with_passphrase(vault_b.clone(), cache_b.clone(), "sync-secret").unwrap();
    let view_b_off = mgr_b_off.open_view("main").unwrap();
    view_b_off.write_full_file("file_b.txt", b"Device B change").unwrap();
    let snap_b = view_b_off.snapshot("Device B concurrent commit", false).unwrap();
    assert!(snap_b.divergent_view.is_none());
    let head_b = snap_b.layer_id;
    mgr_b_off.sync_layer_to_provider(&head_b, provider.as_ref()).unwrap();
    mgr_b_off.sync_view_head_to_provider("main", provider.as_ref()).unwrap();

    // Check remote provider heads: both sibling heads must exist under heads/main/
    let main_heads = provider.list_view_heads("main").unwrap();
    assert!(main_heads.contains(&head_a), "Device A's head must be published");
    assert!(main_heads.contains(&head_b), "Device B's head must be published");

    // Verify both layers are durably stored on the remote provider
    assert!(provider.verify_remote_durability(&head_a).unwrap());
    assert!(provider.verify_remote_durability(&head_b).unwrap());

    // Both head objects exist and match
    assert!(provider.get_view_head_by_id("main", &head_a).unwrap().is_some());
    assert!(provider.get_view_head_by_id("main", &head_b).unwrap().is_some());
}

#[test]
fn test_remote_provider_head_publish_failure_preserves_local_consistency() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let provider = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-fail-head"));

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "fail-secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("doc1.txt", b"Doc 1 version 1").unwrap();
    let snap1 = view.snapshot("Initial snapshot", false).unwrap();
    let initial_head = snap1.layer_id;

    // Stage new dirty modification
    view.write_full_file("doc2.txt", b"Doc 2 dirty").unwrap();
    assert!(view.dirty_count() > 0);

    // Inject simulated remote head publish failure
    provider.set_fail_head_publish(true);

    // Attempt snapshot - remote head publication fails
    let err = view.snapshot("Failed snapshot", false);
    assert!(err.is_err(), "Snapshot must fail when remote head publish fails");

    // Local consistency verification:
    // 1. In-memory head has NOT advanced
    assert_eq!(view.head_layer_id().unwrap(), initial_head);

    // 2. Dirty WAL remains intact and uncorrupted
    assert_eq!(view.dirty_count(), 1);
    let dirty_entries = view.dirty_entries();
    assert!(dirty_entries.contains_key("doc2.txt"));

    // 3. View reopen recovers exact same consistent state from on-disk head and WAL
    drop(view);
    let reopened = mgr.open_view("main").unwrap();
    assert_eq!(reopened.head_layer_id().unwrap(), initial_head);
    assert_eq!(reopened.dirty_count(), 1);
    let reopened_read = reopened.read("doc2.txt", 0, 11).unwrap();
    assert_eq!(reopened_read, b"Doc 2 dirty");

    // Clear simulated failure: retry snapshot succeeds cleanly
    provider.set_fail_head_publish(false);
    let retry_snap = reopened.snapshot("Retry snapshot", false).expect("Retry must succeed");
    assert_eq!(reopened.head_layer_id().unwrap(), retry_snap.layer_id);
    assert_eq!(reopened.dirty_count(), 0);
}

#[test]
fn test_remote_provider_observable_cleanup_failure() {
    let _tmp = tempfile::tempdir().unwrap();
    let provider = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-fail-cleanup"));

    // Staging writer with simulated cleanup failure
    let writer = provider.stage_layer_writer("layer_cleanup_test").unwrap();
    provider.set_fail_cleanup(true);

    // Abort should propagate cleanup failure observably
    let abort_res = writer.abort();
    assert!(abort_res.is_err(), "Cleanup failure during abort must be observable as Err");
    let err_str = abort_res.unwrap_err().to_string();
    assert!(err_str.contains("simulated cleanup failure"));
}

#[test]
fn test_non_seekable_staged_layer_writer() {
    use std::io::Write;

    // A write-only writer that intentionally does NOT implement Seek
    struct WriteOnlySink(Vec<u8>);
    impl Write for WriteOnlySink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let master_key = tarfs_crypto::MasterKey::generate();

    let sample_file = tmp.path().join("sample_input.txt");
    std::fs::write(&sample_file, b"Hello non-seek").unwrap();

    let mut sink = WriteOnlySink(Vec::new());

    let items = vec![
        tarfs_tar::NewLayerItem::NewFile {
            path: "sample.txt".to_string(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime_sec: 1700000000,
            source_path: sample_file,
            xattrs: std::collections::HashMap::new(),
        }
    ];

    let created_at = chrono::Utc::now().to_rfc3339();
    let (index, _enc_idx) = tarfs_tar::write_layer_tar_to_writer(
        &mut sink,
        &master_key,
        "layer_non_seekable",
        vec![],
        "main",
        "Non seekable test",
        &created_at,
        items,
        &vault_dir,
        None,
    ).expect("write_layer_tar_to_writer must succeed on a non-seekable Write-only sink");

    assert_eq!(index.entries.len(), 1);
    assert_eq!(index.entries[0].path, "sample.txt");
    assert!(!sink.0.is_empty(), "Sink received bytes without requiring Seek");
}

#[test]
fn test_filesystem_append_only_heads_across_independent_provider_instances() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("shared_remote");
    let successes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // Each thread uses its OWN provider instance (separate in-memory state), like separate processes.
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let root = root.clone();
            let successes = successes.clone();
            std::thread::spawn(move || {
                let provider = FilesystemRemoteStorageProvider::new(&root);
                let layer = format!("20260101000000_racer{i:02}");
                provider
                    .publish_view_head("main", &layer, format!("head-{i}").as_bytes())
                    .unwrap();
                successes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(successes.load(std::sync::atomic::Ordering::SeqCst), 8, "all 8 independent writers publish successfully without collision");

    let provider = FilesystemRemoteStorageProvider::new(&root);
    let heads = provider.list_view_heads("main").unwrap();
    assert_eq!(heads.len(), 8);

    for i in 0..8 {
        let layer = format!("20260101000000_racer{i:02}");
        assert!(heads.contains(&layer));
        let content = provider.get_view_head_by_id("main", &layer).unwrap().unwrap();
        assert_eq!(content, format!("head-{i}").as_bytes());
    }

    // Invalid view names fail validation
    assert!(provider.publish_view_head("../bad", "layer01", b"data").is_err());
    assert!(provider.list_view_heads("../bad").is_err());
    assert!(provider.get_view_head_by_id("../bad", "layer01").is_err());
}

#[test]
fn test_two_filesystem_provider_instances_serialize_same_layer_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("shared_remote");
    let tar = vec![7u8; 4096];
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let root = root.clone();
            let tar = tar.clone();
            std::thread::spawn(move || {
                let provider = FilesystemRemoteStorageProvider::new(&root);
                provider.upload_layer("20260101000000_samelay", &tar, b"idx-bytes")
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap().expect("concurrent same-layer uploads must all succeed or be idempotent");
    }
    let provider = FilesystemRemoteStorageProvider::new(&root);
    assert!(provider.verify_remote_durability("20260101000000_samelay").unwrap());
}

#[cfg(unix)]
#[test]
fn test_safe_remove_file_surfaces_metadata_errors_but_tolerates_absence() {
    if running_as_root() {
        eprintln!("skipping {}: root bypasses permission checks", module_path!());
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    // Missing file: success.
    safe_remove_file(&tmp.path().join("absent")).unwrap();

    // Parent without search permission: `Path::exists()` would report false and hide this.
    let dir = tmp.path().join("locked");
    std::fs::create_dir(&dir).unwrap();
    let victim = dir.join("orphan.tar");
    std::fs::write(&victim, b"x").unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let res = safe_remove_file(&victim);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(res.is_err(), "permission error must be reported, not treated as absent");
    assert!(victim.exists());
}

#[test]
fn test_filesystem_provider_does_not_claim_cloud_durability_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("cloud_sync_folder");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));
    assert!(!provider.confirms_cloud_durability());

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "dur-secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("a.txt", b"data").unwrap();
    let snap = view.snapshot("local-only persistence", false).unwrap();

    // Local persistence is verifiable, but the layer must NOT become evictable.
    assert!(provider.verify_remote_durability(&snap.layer_id).unwrap());
    let cache = view.layer_cache().expect("layer cache");
    assert!(!cache.is_remotely_durable(&snap.layer_id));
    assert!(mgr.register_layer_remote_durability(&snap.layer_id, provider.as_ref()).is_err());

    // An operator may assert the root itself is the durable remote (e.g. shared NAS).
    let durable = FilesystemRemoteStorageProvider::new(&remote_dir).with_confirmed_durability(true);
    mgr.register_layer_remote_durability(&snap.layer_id, &durable).unwrap();
    assert!(cache.is_remotely_durable(&snap.layer_id));
}

#[test]
fn test_lost_head_ack_is_reconciled_without_duplicate_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let provider = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-lost-ack"));

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "ack-secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("base.txt", b"base").unwrap();
    let base = view.snapshot("base", false).unwrap().layer_id;

    view.write_full_file("pending.txt", b"pending").unwrap();
    provider.set_fail_after_head_publish(true);
    assert!(view.snapshot("lost ack", false).is_err());
    // Remote advanced, local still old and dirty.
    let heads = provider.list_view_heads("main").unwrap();
    assert!(heads.len() >= 2);
    let pending_tip = heads.iter().find(|h| *h != &base).unwrap().clone();
    assert_eq!(view.head_layer_id().unwrap(), base);
    assert_eq!(view.dirty_count(), 1);
    drop(view);
    drop(mgr);

    // Reopen (new process equivalent): the pending record is reconciled idempotently.
    provider.set_fail_after_head_publish(false);
    let mgr2 = VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), "ack-secret").unwrap();
    mgr2.set_remote_provider(provider.clone());
    let view2 = mgr2.open_view("main").unwrap();
    assert_eq!(view2.head_layer_id().unwrap(), pending_tip);
    assert_eq!(view2.dirty_count(), 0);
    assert_eq!(view2.read("pending.txt", 0, 7).unwrap(), b"pending");

    // No duplicate/divergent state: remote heads unchanged and reconcile is idempotent.
    let heads2 = provider.list_view_heads("main").unwrap();
    assert_eq!(heads2, heads);
    assert!(!view2.recover_pending_publication().unwrap());
}

#[test]
fn test_local_head_persist_failure_after_remote_commit_is_recoverable() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let inner_provider = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-local-fail"));

    struct CorruptLocalHeadAfterPublish {
        inner: std::sync::Arc<MockRemoteStorageProvider>,
        head_path: std::path::PathBuf,
        arm: std::sync::atomic::AtomicBool,
    }

    impl tarfs_tar::LayerRangeReader for CorruptLocalHeadAfterPublish {
        fn read_layer_range(
            &self,
            layer_id: &str,
            offset: u64,
            len: usize,
        ) -> anyhow::Result<Vec<u8>> {
            self.inner.read_layer_range(layer_id, offset, len)
        }
    }

    impl RemoteStorageProvider for CorruptLocalHeadAfterPublish {
        fn provider_name(&self) -> &str {
            self.inner.provider_name()
        }
        fn stage_layer_writer(&self, layer_id: &str) -> anyhow::Result<Box<dyn StagedLayerWriter>> {
            self.inner.stage_layer_writer(layer_id)
        }
        fn upload_layer_stream(
            &self,
            layer_id: &str,
            tar_reader: &mut dyn std::io::Read,
            tar_len: u64,
            idx_bytes: &[u8],
        ) -> anyhow::Result<()> {
            self.inner.upload_layer_stream(layer_id, tar_reader, tar_len, idx_bytes)
        }
        fn verify_remote_durability(&self, layer_id: &str) -> anyhow::Result<bool> {
            self.inner.verify_remote_durability(layer_id)
        }
        fn get_view_head(&self, view_name: &str) -> anyhow::Result<Option<Vec<u8>>> {
            self.inner.get_view_head(view_name)
        }
        fn list_remote_views(&self) -> anyhow::Result<Vec<String>> {
            self.inner.list_remote_views()
        }
        fn get_layer_tar_stream(&self, layer_id: &str, writer: &mut dyn std::io::Write) -> anyhow::Result<bool> {
            self.inner.get_layer_tar_stream(layer_id, writer)
        }
        fn get_layer_idx(&self, layer_id: &str) -> anyhow::Result<Option<Vec<u8>>> {
            self.inner.get_layer_idx(layer_id)
        }
        fn register_mount(&self, view_name: &str, record: &MountRecord) -> anyhow::Result<()> {
            self.inner.register_mount(view_name, record)
        }
        fn remove_mount(&self, view_name: &str, mount_id: &str) -> anyhow::Result<bool> {
            self.inner.remove_mount(view_name, mount_id)
        }
        fn list_mounts(&self, view_name: &str, include_expired: bool) -> anyhow::Result<Vec<MountRecord>> {
            self.inner.list_mounts(view_name, include_expired)
        }
        fn trim_subsumed_head(
            &self,
            view_name: &str,
            head_id: &str,
            retained_tip_id: &str,
            proof: &SubsumptionProof,
        ) -> anyhow::Result<bool> {
            self.inner.trim_subsumed_head(view_name, head_id, retained_tip_id, proof)
        }
        fn publish_view_head(&self, view_name: &str, head_id: &str, head_bytes: &[u8]) -> anyhow::Result<()> {
            self.inner.publish_view_head(view_name, head_id, head_bytes)?;
            if self.arm.swap(false, std::sync::atomic::Ordering::SeqCst) {
                std::fs::remove_file(&self.head_path)?;
                std::fs::create_dir(&self.head_path)?;
            }
            Ok(())
        }
        fn list_view_heads(&self, view_name: &str) -> anyhow::Result<Vec<String>> {
            self.inner.list_view_heads(view_name)
        }
        fn get_view_head_by_id(&self, view_name: &str, head_id: &str) -> anyhow::Result<Option<Vec<u8>>> {
            self.inner.get_view_head_by_id(view_name, head_id)
        }
    }

    let head_path = vault_dir.join("heads").join("main.head.enc");
    let provider = std::sync::Arc::new(CorruptLocalHeadAfterPublish {
        inner: inner_provider,
        head_path: head_path.clone(),
        arm: std::sync::atomic::AtomicBool::new(false),
    });

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "loc-secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("base.txt", b"base").unwrap();
    let base = view.snapshot("base", false).unwrap().layer_id;

    view.write_full_file("late.txt", b"late").unwrap();

    // Make the local head save fail AFTER the remote publish: a directory occupies the head path.
    let saved = std::fs::read(&head_path).unwrap();
    provider.arm.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(view.snapshot("local persist fails", false).is_err());
    let heads = provider.list_view_heads("main").unwrap();
    let remote_tip = heads.iter().find(|h| *h != &base).unwrap().clone();
    assert_ne!(remote_tip, base, "remote advanced before the local failure");
    std::fs::remove_dir(&head_path).unwrap();
    std::fs::write(&head_path, &saved).unwrap();
    drop(view);
    drop(mgr);

    let mgr2 = VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), "loc-secret").unwrap();
    mgr2.set_remote_provider(provider.clone());
    let view2 = mgr2.open_view("main").unwrap();
    assert_eq!(view2.head_layer_id().unwrap(), remote_tip);
    assert_eq!(view2.dirty_count(), 0);
    assert_eq!(view2.read("late.txt", 0, 4).unwrap(), b"late");
}

#[test]
fn test_pending_recovery_fails_closed_and_preserves_record_on_corrupt_head() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let provider = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-corrupt-head"));

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "corrupt-secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("base.txt", b"base").unwrap();
    let base = view.snapshot("base", false).unwrap().layer_id;

    view.write_full_file("pending.txt", b"pending").unwrap();
    provider.set_fail_after_head_publish(true);
    assert!(view.snapshot("lost ack", false).is_err());
    let heads = provider.list_view_heads("main").unwrap();
    let pending_tip = heads.iter().find(|h| *h != &base).unwrap().clone();

    // Corrupt the published remote head bytes on the provider
    provider.set_fail_after_head_publish(false);
    provider.publish_view_head("main", &pending_tip, b"garbage_corrupted_head_bytes").unwrap();

    // Attempting recovery now must fail closed and preserve pending_publish.json
    let res = view.recover_pending_publication();
    assert!(res.is_err(), "Recovery must fail closed on corrupt remote head");
    let pending_file = cache_dir.join("views").join("main").join("pending_publish.json");
    assert!(pending_file.exists(), "Pending record must be preserved on verification failure");
}

#[test]
fn test_mode_a_vault_manager_bypasses_duplicate_tar_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote_sync_folder");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "mode-a-secret", None).unwrap();
    mgr.set_remote_provider(provider);

    assert!(mgr.is_bypass_cache_for_local_tar());

    let view = mgr.open_view("main").unwrap();
    assert!(view.is_bypass_cache_for_local_tar());

    let payload = vec![0x7Au8; 128 * 1024];
    view.write_full_file("large.bin", &payload).unwrap();
    let snap = view.snapshot("mode a commit", false).unwrap();

    let read_back = view.read("large.bin", 0, payload.len()).unwrap();
    assert_eq!(read_back, payload);

    // Zero duplicate .tar or .ranges files may be written into cache_dir/layers/
    let cache = mgr.layer_cache().expect("layer cache configured");
    assert!(
        !cache.layer_tar_path(&snap.layer_id).exists(),
        "Mode A must not duplicate local .tar into cache_dir/layers/"
    );
    assert!(
        !cache.layer_ranges_path(&snap.layer_id).exists(),
        "Mode A must not create .ranges manifest in cache_dir/layers/"
    );
}
