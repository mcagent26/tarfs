//! Targeted regression tests verifying resolution of current review findings:
//! - Distinguish missing head from corrupt/unreadable head (fails closed, no overwrite)
//! - Preserve and fail closed on corrupt WAL (no silent empty reset)
//! - Reject cloning into an existing view (fails safely, leaves existing view unchanged)
//! - POSIX directory semantics: mkdir rejects existing path, unlink rejects directory,
//!         recursive subtree rename migrates both upper WAL and lower composite entries.
//! - Target-only metadata merge preservation & conflicting metadata conflict detection
//! - Compaction rejected when live clones share ancestry
#![allow(clippy::disallowed_methods)]

use std::fs;
use tarfs_vfs::*;

#[test]
fn test_corrupt_view_head_fails_closed_without_overwriting() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    // Initialize vault and create a view with committed data
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("important.txt", b"critical data").unwrap();
    let snap = view.snapshot("initial commit", false).unwrap();
    assert!(snap.layer_id.len() > 0);
    drop(view);
    drop(mgr);

    let head_path = vault_dir.join("heads").join("main.head.enc");
    assert!(head_path.is_file(), "Head file must exist on disk");
    let original_bytes = fs::read(&head_path).unwrap();

    // Corrupt the view head file with random invalid bytes
    fs::write(&head_path, b"corrupted random metadata bytes that fail AEAD decrypt").unwrap();

    // Attempting to reopen the vault/view must FAIL closed
    let mgr2 = VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), "pass123").unwrap();
    let err = mgr2.open_view("main").err().expect("expected open to fail");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Failed to load corrupt or unreadable view head")
            || err_msg.contains("Failed to authenticate view head"),
        "Unexpected error: {err_msg}"
    );

    // Verify the corrupt file on disk was NOT overwritten with an empty head
    let disk_bytes_after = fs::read(&head_path).unwrap();
    assert_eq!(
        disk_bytes_after,
        b"corrupted random metadata bytes that fail AEAD decrypt",
        "Corrupt head file must be preserved on disk for recovery and never overwritten"
    );

    // Restore original bytes to prove opening succeeds once restored
    fs::write(&head_path, &original_bytes).unwrap();
    let mgr3 = VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), "pass123").unwrap();
    let view3 = mgr3.open_view("main").unwrap();
    assert_eq!(view3.read("important.txt", 0, 100).unwrap(), b"critical data");
}

#[test]
fn test_broken_symlink_view_head_fails_closed_without_overwriting() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let cache_dir = tmp.path().join("cache");

        let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
        let view = mgr.open_view("main").unwrap();
        view.write_full_file("test.txt", b"data").unwrap();
        view.snapshot("initial", false).unwrap();
        drop(view);
        drop(mgr);

        // Replace main.head.enc with a broken symlink pointing to a nonexistent file
        let head_path = vault_dir.join("heads").join("main.head.enc");
        fs::remove_file(&head_path).unwrap();
        symlink("nonexistent_target_file.enc", &head_path).unwrap();

        // Attempting to reopen the view must fail closed
        let mgr2 = VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), "pass123").unwrap();
        let err = mgr2.open_view("main").err().expect("expected open to fail");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("symlink, which is not permitted")
                || err_msg.contains("Failed to query filesystem metadata"),
            "Unexpected error message: {err_msg}"
        );

        // Verify the symlink on disk was NOT overwritten by an empty head
        let meta = fs::symlink_metadata(&head_path).expect("symlink must still exist");
        assert!(meta.file_type().is_symlink(), "Symlink must be preserved on disk and not overwritten");

        // Clone destination head check: cloning to a broken symlink name must also be rejected
        let good_view = mgr2.open_view("scratch").unwrap();
        let scratch_head = vault_dir.join("heads").join("broken_dest.head.enc");
        symlink("nonexistent_clone_dest.enc", &scratch_head).unwrap();
        let clone_err = good_view.clone_to("broken_dest").err().expect("clone to symlink must fail");
        assert!(clone_err.to_string().contains("already exists"), "Unexpected clone error: {clone_err}");
    }
}

#[test]
fn test_file_flags_and_direct_io() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // 1. Create a staged upper file
    view.write_full_file("test.txt", b"hello world").unwrap();

    // 2. Open standard buffered file handle
    let handle_buffered = view.open_file_with_flags("test.txt", libc::O_RDWR).unwrap();
    assert!(!handle_buffered.is_direct_io(), "Default handle must not force Direct-I/O");
    assert!(handle_buffered.upper_file.is_some());
    let mut buf = vec![0u8; 5];
    let n = handle_buffered.read(&view, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");

    // 3. Open Direct-I/O file handle honoring user flag
    let handle_direct = view.open_file_with_flags("test.txt", libc::O_RDONLY | VFS_O_DIRECT).unwrap();
    assert!(handle_direct.is_direct_io(), "Must honor user O_DIRECT flag");
    assert!(handle_direct.upper_file.is_some());

    // 4. Snapshot to lower layer
    let _snap = view.snapshot("snap1", false).unwrap();

    // 5. Open lower file read-only
    let handle_lower = view.open_file_with_flags("test.txt", libc::O_RDONLY).unwrap();
    assert!(handle_lower.lower_entry.is_some());
    assert!(handle_lower.lower_lease.is_some());
    assert!(handle_lower.upper_file.is_none());

    // 6. Open lower file with write flags (must trigger full-file CoW to upper)
    let mut handle_cow = view.open_file_with_flags("test.txt", libc::O_RDWR).unwrap();
    assert!(handle_cow.upper_file.is_some(), "Write open must copy-up to upper");
    handle_cow.write(&view, 6, b"tarfs").unwrap();
    assert_eq!(view.read("test.txt", 0, 11).unwrap(), b"hello tarfs");
}

#[test]
fn test_corrupt_wal_fails_closed_without_overwriting() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("uncommitted.txt", b"dirty bytes").unwrap();
    assert_eq!(view.dirty_count(), 1);
    drop(view);
    drop(mgr);

    // Corrupt the WAL JSON file
    let wal_path = cache_dir.join("views").join("main").join("wal.json");
    assert!(wal_path.is_file());
    fs::write(&wal_path, b"{ \"dirty\": { \"invalid json truncated...").unwrap();

    // Reopening the view must fail closed rather than silently treating WAL as empty
    let mgr2 = VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), "pass123").unwrap();
    let err = mgr2.open_view("main").err().expect("expected open to fail");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Failed to deserialize WAL"),
        "Expected WAL deserialization error, got: {err_msg}"
    );

    // Verify the corrupt WAL file was preserved on disk and not overwritten
    let wal_data = fs::read_to_string(&wal_path).unwrap();
    assert_eq!(
        wal_data,
        "{ \"dirty\": { \"invalid json truncated...",
        "Corrupted WAL must be preserved for forensic recovery"
    );
}

#[test]
fn test_reject_cloning_into_existing_view() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
    let main_view = mgr.open_view("main").unwrap();
    main_view.write_full_file("main.txt", b"main content").unwrap();
    main_view.snapshot("main snap", false).unwrap();

    // Create an existing view "feature" with its own distinct content
    let feat_view = main_view.clone_to("feature").unwrap();
    feat_view.write_full_file("feature.txt", b"feature content").unwrap();
    let feat_snap = feat_view.snapshot("feature snap", false).unwrap();

    // 1. Attempt clone_view to existing "feature" via VaultManager
    let err1 = mgr.clone_view("main", "feature").err().expect("expected clone to fail");
    assert!(
        err1.to_string().contains("already exists") || err1.to_string().contains("already active"),
        "Unexpected error: {err1}"
    );

    // 2. Attempt direct clone_to to existing "feature" via TarFsView
    let err2 = main_view.clone_to("feature").err().expect("expected clone to fail");
    assert!(
        err2.to_string().contains("already exists"),
        "Unexpected error: {err2}"
    );

    // 3. Attempt control action "clone:feature" via .tarfs/ctl
    let err3 = main_view.execute_control_action("clone:feature").unwrap_err();
    assert!(
        err3.to_string().contains("already exists"),
        "Unexpected error: {err3}"
    );

    // Verify the existing "feature" view was completely unmodified
    let feat_check = mgr.open_view("feature").unwrap();
    assert_eq!(feat_check.head_layer_id(), Some(feat_snap.layer_id));
    assert_eq!(feat_check.read("feature.txt", 0, 100).unwrap(), b"feature content");
}

#[test]
fn test_posix_directory_semantics_and_subtree_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // 1. mkdir: creating an existing file or directory must fail with EEXIST
    view.mkdir("dir1", 0o755).unwrap();
    let err_exist = view.mkdir("dir1", 0o755).unwrap_err();
    assert!(err_exist.to_string().contains("EEXIST"), "Expected EEXIST, got: {err_exist}");

    view.write_full_file("dir1/file1.txt", b"hello").unwrap();
    let err_file_exist = view.mkdir("dir1/file1.txt", 0o755).unwrap_err();
    assert!(err_file_exist.to_string().contains("EEXIST"), "Expected EEXIST, got: {err_file_exist}");

    // 2. unlink: attempting to unlink a directory must fail with EISDIR
    let err_unlink_dir = view.unlink("dir1").unwrap_err();
    assert!(err_unlink_dir.to_string().contains("EISDIR"), "Expected EISDIR, got: {err_unlink_dir}");

    // 3. Subtree-aware directory rename:
    // Create nested structure:
    // dir1/file1.txt (committed in lower layer)
    // dir1/subdir/file2.txt (committed in lower layer)
    // dir1/dirty.txt (uncommitted in upper layer)
    view.mkdir("dir1/subdir", 0o755).unwrap();
    view.write_full_file("dir1/subdir/file2.txt", b"nested content").unwrap();
    view.snapshot("commit lower layers", false).unwrap();

    // Add an uncommitted upper file
    view.write_full_file("dir1/dirty.txt", b"uncommitted dirty content").unwrap();

    // Rename dir1 into dir2 (containing both lower and upper descendants)
    view.rename("dir1", "dir2").unwrap();

    // Old paths must return ENOENT
    assert!(view.read("dir1/file1.txt", 0, 10).is_err());
    assert!(view.read("dir1/subdir/file2.txt", 0, 10).is_err());
    assert!(view.read("dir1/dirty.txt", 0, 10).is_err());
    assert!(view.readdir("dir1").is_err());

    // New paths must be readable and present
    assert_eq!(view.read("dir2/file1.txt", 0, 10).unwrap(), b"hello");
    assert_eq!(view.read("dir2/subdir/file2.txt", 0, 20).unwrap(), b"nested content");
    assert_eq!(view.read("dir2/dirty.txt", 0, 30).unwrap(), b"uncommitted dirty content");

    let children = view.readdir("dir2").unwrap();
    let child_names: Vec<String> = children.into_iter().map(|c| c.name).collect();
    assert!(child_names.contains(&"file1.txt".to_string()));
    assert!(child_names.contains(&"subdir".to_string()));
    assert!(child_names.contains(&"dirty.txt".to_string()));

    // Invalid rename into subdirectory of itself
    let err_inval = view.rename("dir2", "dir2/nested").unwrap_err();
    assert!(err_inval.to_string().contains("EINVAL"), "Expected EINVAL, got: {err_inval}");

    // Commit the renamed tree and verify clean state
    let rename_snap = view.snapshot("snapshot renamed directory", false).unwrap();
    assert_eq!(view.dirty_count(), 0);

    // Reopen and verify persistent integrity after commit
    drop(view);
    let view_reopened = mgr.open_view("main").unwrap();
    assert_eq!(view_reopened.head_layer_id(), Some(rename_snap.layer_id));
    assert_eq!(view_reopened.read("dir2/file1.txt", 0, 10).unwrap(), b"hello");
    assert_eq!(view_reopened.read("dir2/subdir/file2.txt", 0, 20).unwrap(), b"nested content");
    assert_eq!(view_reopened.read("dir2/dirty.txt", 0, 30).unwrap(), b"uncommitted dirty content");
}

#[test]
fn test_target_only_metadata_merge_preservation_and_conflicts() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
    let main_view = mgr.open_view("main").unwrap();

    // Base commit: file with default mode 0o644
    main_view.write_full_file("target_only.txt", b"same content").unwrap();
    main_view.write_full_file("conflicting_meta.txt", b"same content").unwrap();
    main_view.chmod("target_only.txt", 0o644).unwrap();
    main_view.chmod("conflicting_meta.txt", 0o644).unwrap();
    let _base_snap = main_view.snapshot("base commit", false).unwrap();

    // Feature branch:
    // - Does NOT touch target_only.txt
    // - Changes conflicting_meta.txt to mode 0o777
    let feat_view = main_view.clone_to("feature").unwrap();
    feat_view.chmod("conflicting_meta.txt", 0o777).unwrap();
    let _feat_snap = feat_view.snapshot("feature metadata change", false).unwrap();

    // Target view ("main"):
    // - Changes target_only.txt to mode 0o755 (TARGET-ONLY change)
    // - Changes conflicting_meta.txt to mode 0o700 (CONFLICTING change)
    main_view.chmod("target_only.txt", 0o755).unwrap();
    main_view.chmod("conflicting_meta.txt", 0o700).unwrap();
    main_view.snapshot("main metadata change", false).unwrap();

    // Perform 3-way merge
    let report = main_view.merge_from("feature").unwrap();

    // target_only.txt must be auto-merged retaining the target-only 0o755 mode
    assert!(
        report.auto_merged_paths.contains(&"target_only.txt".to_string()),
        "target_only.txt must be auto-merged"
    );
    let attr_target_only = main_view.getattr("target_only.txt").unwrap();
    assert_eq!(
        attr_target_only.mode & 0o777,
        0o755,
        "Target-only chmod must be preserved"
    );

    // conflicting_meta.txt must be detected as a conflict
    assert!(
        report.conflict_paths.contains(&"conflicting_meta.txt".to_string()),
        "conflicting_meta.txt must be classified as a conflict"
    );

    // Resolve the conflict by selecting local version
    main_view.unlink(".tarfs/merge/incoming/conflicting_meta.txt").unwrap();

    // Snapshot the merge commit
    let merge_snap = main_view.snapshot("resolved merge", false).unwrap();
    assert_eq!(merge_snap.parents.len(), 2);

    // Reopen main view and verify target-only mode was durably preserved in the DAG tree
    drop(main_view);
    let main_reopened = mgr.open_view("main").unwrap();
    let attr_after = main_reopened.getattr("target_only.txt").unwrap();
    assert_eq!(
        attr_after.mode & 0o777,
        0o755,
        "Target-only chmod must survive merge commit and materialize_tree"
    );
}

#[test]
fn test_compaction_rejected_when_live_clones_share_ancestry() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();
    let main_view = mgr.open_view("main").unwrap();
    main_view.write_full_file("shared.txt", b"shared base").unwrap();
    main_view.snapshot("L1", false).unwrap();
    main_view.write_full_file("file2.txt", b"file2").unwrap();
    main_view.snapshot("L2", false).unwrap();

    // Clone live view "dev" sharing ancestry
    let dev_view = main_view.clone_to("dev").unwrap();
    dev_view.write_full_file("dev.txt", b"dev work").unwrap();
    dev_view.snapshot("dev L3", false).unwrap();

    // Compacting "main" must be REJECTED because "dev" shares ancestry
    let compact_err = mgr.compact_view("main").unwrap_err();
    let err_msg = compact_err.to_string();
    assert!(
        err_msg.contains("Compaction is rejected while live clones share ancestry")
            || err_msg.contains("shares ancestry"),
        "Unexpected error: {err_msg}"
    );

    // Both views remain intact
    assert_eq!(main_view.read("shared.txt", 0, 20).unwrap(), b"shared base");
    assert_eq!(dev_view.read("shared.txt", 0, 20).unwrap(), b"shared base");
}

#[test]
fn test_e2e_bug_2b_refresh_remote_tips_fails_closed_on_corrupt_sidecar() {
    use std::sync::Arc;
    use tarfs_vfs::FilesystemRemoteStorageProvider;

    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));

    // Client A creates base + L2 and publishes to remote
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, "pass123", None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("f1.txt", b"layer 1 data").unwrap();
    let snap1_id = view_a.snapshot("L1", false).unwrap().layer_id;
    view_a.write_full_file("f2.txt", b"layer 2 data").unwrap();
    let snap2 = view_a.snapshot("L2", false).unwrap();

    // Corrupt L2's .idx.enc on the remote provider
    let remote_idx = remote_dir.join("layers").join(format!("{}.idx.enc", snap2.layer_id));
    assert!(remote_idx.is_file());
    fs::write(&remote_idx, b"corrupted sidecar bytes").unwrap();

    // Client B in stream mode must fail closed rather than silently truncating DAG walk
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    // Copy vault header so Client B can unlock the same vault
    fs::create_dir_all(&vault_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, "pass123").unwrap();
    mgr_b.set_stream_mode(true);
    mgr_b.set_remote_provider(provider.clone());

    let err = mgr_b.refresh_remote_tips("main").unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("authenticate") || msg.contains("index") || msg.contains("corrupt") || msg.contains("decrypt") || msg.contains("Failed"),
        "Expected index failure in stream mode, got: {msg}"
    );

    // Client C in standard (non-stream) mode recovers the corrupt sidecar from the .tar archive
    let vault_c = tmp.path().join("vault_c");
    let cache_c = tmp.path().join("cache_c");
    fs::create_dir_all(&vault_c).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_c.join("tarfs.vault")).unwrap();
    let mgr_c = VaultManager::open_with_passphrase(vault_c.clone(), cache_c, "pass123").unwrap();
    let _view_c = mgr_c.open_view("main").unwrap();
    mgr_c.set_remote_provider(provider);

    let tips = mgr_c.refresh_remote_tips("main").unwrap();
    assert!(tips.contains(&snap2.layer_id));
    assert!(vault_c.join("layers").join(format!("{}.tar", snap2.layer_id)).is_file());
    assert!(vault_c.join("layers").join(format!("{}.tar", snap1_id)).is_file());
}

#[test]
fn test_e2e_bug_2c_refresh_remote_tips_caches_cross_layer_blob_references() {
    use std::sync::Arc;
    use tarfs_vfs::FilesystemRemoteStorageProvider;

    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));

    // Client A creates L1 with data.bin, then a zero-copy chmod/rename in L2 referencing L1's blob
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, "pass123", None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("data.bin", b"cross-layer payload bytes").unwrap();
    let snap1 = view_a.snapshot("L1", false).unwrap();

    // Zero-copy chmod creates a MetadataOnlyFile in L2 whose blob_layer_id points to L1
    view_a.chmod("data.bin", 0o755).unwrap();
    let snap2 = view_a.snapshot("L2", false).unwrap();

    // E2E-BUG-2e: Isolate entry.blob_layer_id from idx.parents by clearing L2's parents
    // in the remote .idx.enc sidecar, so L1 is reachable exclusively via entry.blob_layer_id.
    let mut l2_idx =
        tarfs_tar::load_layer_index(&vault_a, mgr_a.master_key(), &snap2.layer_id).unwrap();
    l2_idx.parents.clear();
    let sealed_l2_idx = tarfs_tar::seal_index(mgr_a.master_key(), &l2_idx).unwrap();
    let remote_l2_idx_path = remote_dir
        .join("layers")
        .join(format!("{}.idx.enc", snap2.layer_id));
    fs::write(&remote_l2_idx_path, sealed_l2_idx).unwrap();

    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b.clone(), cache_b, "pass123").unwrap();
    let view_b = mgr_b.open_view("main").unwrap();
    mgr_b.set_remote_provider(provider);

    let tips = mgr_b.refresh_remote_tips("main").unwrap();
    assert!(tips.contains(&snap2.layer_id));
    assert!(vault_b.join("layers").join(format!("{}.tar", snap1.layer_id)).is_file());
    assert!(vault_b.join("layers").join(format!("{}.tar", snap2.layer_id)).is_file());

    // Merge and read data.bin on Client B
    view_b.merge_from_head(&snap2.layer_id, None).unwrap();
    assert_eq!(view_b.read("data.bin", 0, 100).unwrap(), b"cross-layer payload bytes");
}

#[test]
fn test_e2e_bug_2d_missing_remote_layer_fails_closed_without_leaking_tmp() {
    use std::sync::Arc;
    use tarfs_vfs::FilesystemRemoteStorageProvider;

    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));

    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, "pass123", None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("file.txt", b"payload").unwrap();
    let snap1 = view_a.snapshot("L1", false).unwrap();

    // Remove L1's .tar and .idx.enc from remote so L1 is missing
    fs::remove_file(remote_dir.join("layers").join(format!("{}.tar", snap1.layer_id))).unwrap();
    let _ = fs::remove_file(remote_dir.join("layers").join(format!("{}.idx.enc", snap1.layer_id)));

    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b.clone(), cache_b, "pass123").unwrap();
    let _view_b = mgr_b.open_view("main").unwrap();

    // Must fail closed instead of silently skipping the missing remote layer
    let err = mgr_b.refresh_remote_tips("main").err();
    assert!(
        mgr_b
            .pull_view_from_provider("main", provider.as_ref())
            .is_err(),
        "Missing remote layer must fail closed"
    );
    let _ = err;

    // Verify no leaked .tmp.* files in vault_b/layers
    let layers_dir = vault_b.join("layers");
    if layers_dir.exists() {
        for entry in fs::read_dir(&layers_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains(".tmp."), "Leaked temp file: {name}");
        }
    }
}

#[test]
fn test_e2e_bug_2d_stream_mode_corrupt_idx_removed_on_failure_for_retry() {
    use std::sync::Arc;
    use tarfs_vfs::FilesystemRemoteStorageProvider;

    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));

    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, "pass123", None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("stream.txt", b"stream bytes").unwrap();
    let snap1 = view_a.snapshot("L1", false).unwrap();

    let remote_idx = remote_dir.join("layers").join(format!("{}.idx.enc", snap1.layer_id));
    let valid_idx_bytes = fs::read(&remote_idx).unwrap();
    fs::write(&remote_idx, b"corrupted sidecar bytes").unwrap();

    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b.clone(), cache_b, "pass123")
        .unwrap()
        .with_stream_mode(true);
    let _view_b = mgr_b.open_view("main").unwrap();

    // First pull fails due to corrupt remote .idx.enc, and must remove local_idx
    assert!(mgr_b.pull_view_from_provider("main", provider.as_ref()).is_err());
    let local_idx = vault_b.join("layers").join(format!("{}.idx.enc", snap1.layer_id));
    assert!(
        !local_idx.exists(),
        "Corrupt .idx.enc downloaded in stream mode must be removed on failure"
    );

    // Repair remote .idx.enc and retry: must now succeed
    fs::write(&remote_idx, &valid_idx_bytes).unwrap();
    mgr_b.pull_view_from_provider("main", provider.as_ref()).unwrap();
    assert!(local_idx.is_file());
}
