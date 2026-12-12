//! Projection reconciliation test suite.
//!
//! Verifies external create, modify, delete, rename, conflict edits,
//! idempotence, virtual control protection, and read-only mount enforcement.
#![allow(clippy::disallowed_methods)]

use std::fs;
use tarfs_mount::{ LocalMountHandle, MountMode, TarFsMount };
use tarfs_vfs::VaultManager;

#[test]
fn test_projection_reconciliation_external_mutations_and_idempotence() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_reconcile");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // 1. Initial file via VFS
    view.write_full_file("initial.txt", b"Initial content").unwrap();
    view.snapshot("Initial commit", false).unwrap();

    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    assert!(mount_dir.join("initial.txt").exists());

    // 2. External Create: create external.txt directly on host filesystem
    fs::write(mount_dir.join("external.txt"), b"Created by external app").unwrap();

    // 3. External Modify: modify initial.txt directly on host filesystem
    fs::write(mount_dir.join("initial.txt"), b"Modified by external app").unwrap();

    // 4. External Nested Dir + File
    let sub_dir = mount_dir.join("nested/folder");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(sub_dir.join("nested_file.txt"), b"Nested content").unwrap();

    // Sync from mount dir into VFS
    mount.sync().unwrap();

    // Verify VFS state
    assert_eq!(view.read("external.txt", 0, 100).unwrap(), b"Created by external app");
    assert_eq!(view.read("initial.txt", 0, 100).unwrap(), b"Modified by external app");
    assert_eq!(
        view.read("nested/folder/nested_file.txt", 0, 100).unwrap(),
        b"Nested content"
    );

    // 5. Idempotence Check: repeated sync with no disk changes must succeed cleanly
    let dirty_count_before = view.dirty_count();
    mount.sync().unwrap();
    mount.sync().unwrap();
    assert_eq!(view.dirty_count(), dirty_count_before);

    // 6. External Delete: remove external.txt and nested/folder
    fs::remove_file(mount_dir.join("external.txt")).unwrap();
    fs::remove_dir_all(mount_dir.join("nested")).unwrap();

    mount.sync().unwrap();

    assert!(view.getattr("external.txt").is_err());
    assert!(view.getattr("nested/folder/nested_file.txt").is_err());
    assert!(view.getattr("nested/folder").is_err());
    assert!(view.getattr("nested").is_err());

    // 7. Virtual Control Directory Protection
    // Writing arbitrary files into .tarfs/ on disk must not create user files in VFS
    fs::write(mount_dir.join(".tarfs/injected.txt"), b"malicious injection").unwrap();
    mount.sync().unwrap();
    assert!(view.getattr(".tarfs/injected.txt").is_err());
    assert!(view.getattr("injected.txt").is_err());
}

#[test]
fn test_read_only_mount_rejects_sync_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_ro");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("readonly.txt", b"Immutable content").unwrap();

    // Mount in explicit ReadOnly mode
    let ro_mount = LocalMountHandle::mount_with_mode(
        view.clone(),
        mount_dir.clone(),
        MountMode::ReadOnly,
        None,
        None,
    )
    .unwrap();
    assert!(ro_mount.is_read_only());

    // Syncing without changes succeeds
    ro_mount.sync().unwrap();

    // Modifying the file on disk
    fs::write(mount_dir.join("readonly.txt"), b"Tampered").unwrap();

    // Syncing mutations on a read-only mount must fail closed with EPERM
    let sync_err = ro_mount.sync().unwrap_err();
    assert!(sync_err.to_string().contains("read-only"));
}

#[test]
fn test_read_only_mount_detects_deleted_files_s4_7() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_ro_del");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("file1.txt", b"First").unwrap();
    view.write_full_file("file2.txt", b"Second").unwrap();

    let ro_mount = LocalMountHandle::mount_with_mode(
        view.clone(),
        mount_dir.clone(),
        MountMode::ReadOnly,
        None,
        None,
    )
    .unwrap();

    // Delete file2.txt from the mount directory on disk
    fs::remove_file(mount_dir.join("file2.txt")).unwrap();

    // Sync must detect the deletion and fail closed with EPERM
    let err = ro_mount.sync().unwrap_err();
    assert!(err.to_string().contains("read-only"));
    assert!(err.to_string().contains("deleted"));
}

#[test]
fn test_unmount_syncs_dirty_files_and_remount_preserves_data_s4_2() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_unmount_preserves");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // Mount session 1
    let mount1 = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();

    // Write file directly to mount dir on disk without manual mount.sync()
    fs::write(mount_dir.join("work_in_progress.txt"), b"Critical unsaved work").unwrap();

    // Unmount must automatically synchronize un-synced dirty files into VFS and clear plaintext mount dir!
    mount1.unmount().unwrap();
    assert!(!mount_dir.join("work_in_progress.txt").exists(), "projected plaintext file must be removed on unmount");

    // Verify VFS now contains the file
    let vfs_bytes = view.read("work_in_progress.txt", 0, 100).unwrap();
    assert_eq!(vfs_bytes, b"Critical unsaved work");

    // Mount session 2 at the same path
    let mount2 = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();

    // Verify file is still intact on disk and not wiped by remount projection
    assert!(mount_dir.join("work_in_progress.txt").exists());
    assert_eq!(
        fs::read(mount_dir.join("work_in_progress.txt")).unwrap(),
        b"Critical unsaved work"
    );

    mount2.unmount().unwrap();
}

#[test]
fn test_streaming_large_file_projection_and_reconciliation_s4_3() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_streaming");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // Create a 2 MiB file in chunks
    let mut large_payload = Vec::with_capacity(2 * 1024 * 1024);
    for i in 0..(2 * 1024 * 1024 / 4) {
        large_payload.extend_from_slice(&(i as u32).to_le_bytes());
    }
    view.write_full_file("large.bin", &large_payload).unwrap();

    // Project onto disk using streaming chunks
    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    let on_disk_bytes = fs::read(mount_dir.join("large.bin")).unwrap();
    assert_eq!(on_disk_bytes.len(), large_payload.len());
    assert_eq!(on_disk_bytes, large_payload);

    // Modify a chunk in the middle on disk
    let mut modified_payload = large_payload.clone();
    modified_payload[1024 * 1024] ^= 0xFF;
    fs::write(mount_dir.join("large.bin"), &modified_payload).unwrap();

    // Sync back into VFS using streaming ingestion
    mount.sync().unwrap();

    let vfs_modified = view.read("large.bin", 0, modified_payload.len()).unwrap();
    assert_eq!(vfs_modified, modified_payload);

    mount.unmount().unwrap();
}

#[test]
fn test_mount_path_safety_rejects_vault_and_cache_overlap_s4_9() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("test.txt", b"important data").unwrap();
    view.snapshot("Initial snapshot", false).unwrap();

    // 1. Equal to vault directory -> must fail
    let err_vault = LocalMountHandle::mount_local(view.clone(), vault_dir.clone()).unwrap_err();
    assert!(err_vault.to_string().contains("overlaps with backing storage root"));

    // 2. Equal to cache directory -> must fail
    let err_cache = LocalMountHandle::mount_local(view.clone(), cache_dir.clone()).unwrap_err();
    assert!(err_cache.to_string().contains("overlaps with backing storage root"));

    // 3. Child inside vault directory -> must fail
    let vault_child = vault_dir.join("subfolder");
    let err_child = LocalMountHandle::mount_local(view.clone(), vault_child).unwrap_err();
    assert!(err_child.to_string().contains("located inside backing storage directory"));

    // 4. Child inside cache directory -> must fail
    let cache_child = cache_dir.join("subfolder");
    let err_cache_child = LocalMountHandle::mount_local(view.clone(), cache_child).unwrap_err();
    assert!(err_cache_child.to_string().contains("located inside backing storage directory"));

    // 5. Parent / ancestor containing the vault and cache -> must fail
    let err_parent = LocalMountHandle::mount_local(view.clone(), tmp.path().to_path_buf()).unwrap_err();
    assert!(err_parent.to_string().contains("contains backing storage directory"));

    // 6. Symlink pointing to vault or cache or directory -> must be rejected
    #[cfg(unix)]
    {
        let symlink_path = tmp.path().join("symlink_mount");
        let target_dir = tmp.path().join("valid_target");
        fs::create_dir_all(&target_dir).unwrap();
        std::os::unix::fs::symlink(&target_dir, &symlink_path).unwrap();

        let err_symlink = LocalMountHandle::mount_local(view.clone(), symlink_path).unwrap_err();
        assert!(err_symlink.to_string().contains("unsafe symlink"));
    }

    // Verify vault and cache data remain 100% intact
    assert!(vault_dir.join("tarfs.vault").exists());
    assert!(vault_dir.join("heads").exists());
    assert!(vault_dir.join("layers").exists());
    let vfs_read = view.read("test.txt", 0, 100).unwrap();
    assert_eq!(vfs_read, b"important data");
}

#[test]
fn test_reconciliation_error_propagation_s4_11() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_error_prop");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // 1. In a read-only mount, external modifications or deletions must fail closed
    let ro_dir = tmp.path().join("mnt_ro");
    let ro_mount = LocalMountHandle::mount_with_mode(view.clone(), ro_dir.clone(), MountMode::ReadOnly, None, None).unwrap();
    fs::write(ro_dir.join("mutation.txt"), b"disallowed").unwrap();
    let sync_err = ro_mount.sync().unwrap_err();
    assert!(sync_err.to_string().contains("EPERM") || sync_err.to_string().contains("Read-only"));

    // 2. Writable mount: failing file ingestion during reconciliation must propagate failure
    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    let unreadable_file = mount_dir.join("unreadable.txt");
    fs::write(&unreadable_file, b"content").unwrap();
    fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o000)).unwrap();

    let ingest_err = mount.sync().unwrap_err();
    assert!(
        ingest_err.to_string().to_lowercase().contains("permission denied")
            || ingest_err.to_string().contains("Os { code: 13")
            || ingest_err.to_string().contains("EACCES"),
        "Sync must fail when file ingestion fails due to permission error: {ingest_err:#}"
    );

    // Restore permissions so ingestion can succeed
    fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o644)).unwrap();
    mount.sync().unwrap();
    assert_eq!(view.read("unreadable.txt", 0, 7).unwrap(), b"content");

    // 3. Conflict resolution failure propagation via .tarfs/merge/incoming removal
    // Setup merge conflict between "main" and "feature"
    view.write_full_file("conflict.txt", b"base version").unwrap();
    view.snapshot("base", false).unwrap();

    let feature_view = mgr.clone_view("main", "feature").unwrap();
    feature_view.write_full_file("conflict.txt", b"feature edit").unwrap();
    feature_view.snapshot("feature edit", false).unwrap();

    view.write_full_file("conflict.txt", b"main edit").unwrap();
    view.snapshot("main edit", false).unwrap();

    let merge_report = view.merge_from("feature").unwrap();
    assert_eq!(merge_report.conflict_paths.len(), 1);
    assert_eq!(view.conflicts().len(), 1);

    // Project conflict into mount directory
    let conflict_mnt_dir = tmp.path().join("mnt_conflict");
    let conflict_mount = LocalMountHandle::mount_local(view.clone(), conflict_mnt_dir.clone()).unwrap();
    let incoming_path = conflict_mnt_dir.join(".tarfs/merge/incoming/conflict.txt");
    assert!(incoming_path.exists(), "Incoming conflict file must be projected");

    // Remove incoming conflict file on disk to signal selecting local version
    fs::remove_file(&incoming_path).unwrap();

    // Restrict permissions on view cache directory so WAL write fails during unlink
    fs::set_permissions(&view.cache_dir, fs::Permissions::from_mode(0o500)).unwrap();

    let conflict_sync_err = conflict_mount.sync().unwrap_err();
    assert!(
        conflict_sync_err.to_string().contains("Failed to resolve conflict for 'conflict.txt'")
            || conflict_sync_err.to_string().to_lowercase().contains("permission denied"),
        "Sync must propagate error when conflict resolution unlink fails: {conflict_sync_err:#}"
    );
    // Conflict must remain unresolved because WAL persistence failed
    assert_eq!(view.conflicts().len(), 1, "Conflict must remain unresolved when sync fails");

    // Restore permissions on view cache directory
    fs::set_permissions(&view.cache_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Now sync must succeed and clear the conflict
    conflict_mount.sync().unwrap();
    assert_eq!(view.conflicts().len(), 0, "Conflict must be resolved after successful sync");
}

#[cfg(unix)]
#[test]
fn test_mounted_chmod_only_sync_and_readonly_detection_e2e_bug_1b() {
    use std::os::unix::fs::PermissionsExt;
    use tarfs_mount::LocalMountHandle;
    use tarfs_vfs::types::DirtyEntry;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    let mnt1 = tmp.path().join("mnt1");
    let mount1 = LocalMountHandle::mount_local(view.clone(), mnt1.clone()).unwrap();
    fs::create_dir_all(mnt1.join("bin_dir")).unwrap();
    fs::set_permissions(mnt1.join("bin_dir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(mnt1.join("script.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(mnt1.join("script.sh"), fs::Permissions::from_mode(0o644)).unwrap();
    mount1.sync().unwrap();
    view.snapshot("initial", false).unwrap();
    mount1.unmount().unwrap();

    // Remount writable and perform permission-only chmod on existing clean file and directory
    let mnt2 = tmp.path().join("mnt2");
    let mount2 = LocalMountHandle::mount_local(view.clone(), mnt2.clone()).unwrap();
    assert_eq!(fs::metadata(mnt2.join("script.sh")).unwrap().permissions().mode() & 0o777, 0o644);
    fs::set_permissions(mnt2.join("script.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(mnt2.join("bin_dir"), fs::Permissions::from_mode(0o700)).unwrap();

    mount2.sync().unwrap();
    let dirty = view.dirty_entries();
    assert!(
        matches!(dirty.get("script.sh"), Some(DirtyEntry::MetadataOnlyFile { entry }) if (entry.mode & 0o777) == 0o755),
        "Expected MetadataOnlyFile dirty entry with mode 0o755, got {:?}",
        dirty.get("script.sh")
    );
    assert!(
        matches!(dirty.get("bin_dir"), Some(DirtyEntry::Directory { mode, .. }) if (mode & 0o777) == 0o700),
        "Expected Directory dirty entry with mode 0o700, got {:?}",
        dirty.get("bin_dir")
    );

    view.snapshot("chmod only", false).unwrap();
    mount2.unmount().unwrap();

    // Remount and verify permissions persisted across snapshot + projection
    let mnt3 = tmp.path().join("mnt3");
    let mount3 = LocalMountHandle::mount_with_options(view.clone(), mnt3.clone(), true, None, None).unwrap();
    assert_eq!(fs::metadata(mnt3.join("script.sh")).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(fs::metadata(mnt3.join("bin_dir")).unwrap().permissions().mode() & 0o777, 0o700);

    // Read-only mount must detect permission-only change on disk and reject sync
    fs::set_permissions(mnt3.join("script.sh"), fs::Permissions::from_mode(0o644)).unwrap();
    let ro_err = mount3.sync().unwrap_err();
    assert!(
        ro_err.to_string().contains("EPERM") || ro_err.to_string().contains("Read-only"),
        "Expected read-only sync error on permission-only change, got: {ro_err:#}"
    );
    fs::set_permissions(mnt3.join("script.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    mount3.unmount().unwrap();
}

#[test]
fn test_sync_uses_blake3_without_reading_tar_chunks() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_blake3");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    let payload = vec![0x5Au8; 128 * 1024];
    view.write_full_file("unchanged.bin", &payload).unwrap();
    let report = view.snapshot("initial 128k", false).unwrap();
    let layer_id = report.layer_id;

    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    assert_eq!(fs::read(mount_dir.join("unchanged.bin")).unwrap(), payload);

    // Remove the committed .tar layer from both vault and cache so any .tar chunk read would fail.
    let vault_tar = vault_dir.join("layers").join(format!("{layer_id}.tar"));
    if vault_tar.exists() {
        fs::remove_file(&vault_tar).unwrap();
    }
    let cache_tar = cache_dir.join("layers").join(format!("{layer_id}.tar"));
    if cache_tar.exists() {
        fs::remove_file(&cache_tar).unwrap();
    }

    // Unchanged file must pass sync() via BLAKE3 comparison against composite.db with zero .tar reads.
    mount.sync().unwrap();
    assert!(view.dirty_entries().is_empty(), "unchanged file must remain clean");

    // Same-size byte modification on disk must still be detected via BLAKE3 and ingested.
    let mut modified = payload;
    modified[4096] ^= 0xFF;
    fs::write(mount_dir.join("unchanged.bin"), &modified).unwrap();
    mount.sync().unwrap();
    assert_eq!(view.dirty_entries().len(), 1, "same-size byte edit must be detected via BLAKE3");
    assert_eq!(view.read("unchanged.bin", 0, modified.len()).unwrap(), modified);
}

#[cfg(unix)]
#[test]
fn test_incremental_project_preserves_inodes_and_refresh_virtual_tarfs_dir() {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_inc");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("keep.txt", b"unchanged content").unwrap();
    view.write_full_file("to_delete.txt", b"remove me").unwrap();
    view.snapshot("base", false).unwrap();

    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    let keep_ino_before = fs::metadata(mount_dir.join("keep.txt")).unwrap().ino();

    // Mutate VFS state directly (simulating merge/resolve/resync-head) and project incrementally.
    view.write_full_file("added.txt", b"new file").unwrap();
    view.unlink("to_delete.txt").unwrap();
    mount.project_vfs_to_mount_dir().unwrap();

    let keep_ino_after = fs::metadata(mount_dir.join("keep.txt")).unwrap().ino();
    assert_eq!(keep_ino_after, keep_ino_before, "incremental project_vfs_to_mount_dir must preserve unchanged file inode");
    assert_eq!(fs::read(mount_dir.join("added.txt")).unwrap(), b"new file");
    assert!(!mount_dir.join("to_delete.txt").exists(), "unexpected disk file must be pruned");

    // refresh_virtual_tarfs_dir updates .tarfs/ without touching user files.
    fs::remove_file(mount_dir.join(".tarfs/status.json")).unwrap();
    mount.refresh_virtual_tarfs_dir().unwrap();
    assert!(mount_dir.join(".tarfs/status.json").exists(), ".tarfs/status.json must be refreshed");
    assert_eq!(fs::metadata(mount_dir.join("keep.txt")).unwrap().ino(), keep_ino_before);
}

#[test]
fn test_tarfs_prefix_sibling_file_preserved_across_sync_and_projection() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_tarfs_sibling");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();

    // Create a legitimate user file sharing the ".tarfs" prefix (not inside ".tarfs/")
    let sibling_path = mount_dir.join(".tarfs-notes");
    fs::write(&sibling_path, b"important user notes").unwrap();
    mount.sync().unwrap();
    assert!(view.getattr(".tarfs-notes").is_ok(), ".tarfs-notes must be ingested into VFS");

    view.snapshot("add .tarfs-notes", false).unwrap();

    // Incremental projection (e.g. merge/resolve/resync-head) must preserve .tarfs-notes on disk
    mount.project_vfs_to_mount_dir().unwrap();
    assert!(sibling_path.exists(), ".tarfs-notes must remain on disk after projection");
    assert_eq!(fs::read(&sibling_path).unwrap(), b"important user notes");
    assert!(view.getattr(".tarfs-notes").is_ok(), ".tarfs-notes must remain in VFS");

    // Subsequent sync must not whiteout .tarfs-notes
    mount.sync().unwrap();
    assert!(view.dirty_entries().is_empty(), ".tarfs-notes must remain clean after sync");
    assert!(view.getattr(".tarfs-notes").is_ok(), ".tarfs-notes must not be whiteouted");
}

#[cfg(unix)]
#[test]
fn test_replaces_fifo_with_projected_regular_file_without_blocking() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_fifo");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("fifo_target.txt", b"regular vfs content").unwrap();
    view.snapshot("base", false).unwrap();

    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    let target = mount_dir.join("fifo_target.txt");
    fs::remove_file(&target).unwrap();

    let status = std::process::Command::new("mkfifo")
        .arg(&target)
        .status()
        .expect("mkfifo should be available on Unix");
    assert!(status.success(), "mkfifo failed");
    assert!(!fs::symlink_metadata(&target).unwrap().file_type().is_file());

    // Projection must unlink the FIFO instead of opening it, then restore the regular file
    mount.project_vfs_to_mount_dir().unwrap();
    let meta = fs::symlink_metadata(&target).unwrap();
    assert!(meta.file_type().is_file(), "FIFO must be replaced with a regular file");
    assert_eq!(fs::read(&target).unwrap(), b"regular vfs content");
}

#[test]
fn test_mount_projection_preserves_file_mtime_across_snapshot_and_remount() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    let mount1 = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    let file_path = mount_dir.join("historical.txt");
    fs::write(&file_path, b"old data").unwrap();

    // Set mtime to 2020-01-01T00:00:00Z (1577836800)
    let old_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_577_836_800);
    fs::File::options()
        .write(true)
        .open(&file_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    mount1.sync_from_mount_dir().unwrap();
    view.snapshot("Preserve mtime", false).unwrap();
    mount1.unmount().unwrap();

    // Remount and verify the projected file keeps the original 2020 mtime
    let mount2 = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    let projected_mtime = fs::metadata(mount_dir.join("historical.txt"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(projected_mtime, 1_577_836_800);
    mount2.unmount().unwrap();
}
