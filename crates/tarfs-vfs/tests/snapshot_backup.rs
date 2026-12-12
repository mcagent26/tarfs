//! Integration tests for Snapshot Atomicity, WAL Clearing, Fault Injection,
//! Cryptographically Verified Backups, and Restorable Checkpoints.
#![allow(clippy::disallowed_methods)]

use std::fs;

/// Root bypasses POSIX permission checks, so tests that rely on chmod to inject
/// failures cannot observe them. Such tests skip when running as root.
fn running_as_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}
use tarfs_vfs::*;

fn setup_vault() -> (tempfile::TempDir, std::sync::Arc<VaultManager>) {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "backup-pass", None).unwrap();
    (tmp, mgr)
}

#[test]
fn test_snapshot_clean_and_dirty_lifecycle() {
    let (_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    // Clean snapshot when no files are dirty (requires force = true)
    let snap0 = view.snapshot("Clean initial snapshot", true).unwrap();
    assert_eq!(snap0.files_committed, 0);
    assert_eq!(snap0.whiteouts_committed, 0);
    assert!(snap0.parents.is_empty());

    // Dirty changes: StagedFile, Directory, Symlink
    view.write_full_file("file1.txt", b"content 1").unwrap();
    view.mkdir("sub_dir", 0o755).unwrap();
    view.symlink("file1.txt", "sub_dir/sym.txt").unwrap();
    assert_eq!(view.dirty_count(), 3);

    let snap1 = view.snapshot("First dirty snapshot", false).unwrap();
    assert_eq!(snap1.files_committed, 2); // file1.txt, sub_dir/sym.txt
    assert_eq!(snap1.parents, vec![snap0.layer_id]);
    assert_eq!(view.dirty_count(), 0);

    // Metadata-only and Whiteout changes
    view.chmod("file1.txt", 0o700).unwrap();
    view.unlink("sub_dir/sym.txt").unwrap();
    assert_eq!(view.dirty_count(), 2);

    let snap2 = view.snapshot("Second snapshot with whiteout and metadata", false).unwrap();
    assert_eq!(snap2.files_committed, 1);
    assert_eq!(snap2.whiteouts_committed, 1);
    assert_eq!(snap2.parents, vec![snap1.layer_id]);
    assert_eq!(view.dirty_count(), 0);
}

#[test]
fn test_snapshot_atomicity_and_recovery() {
    if running_as_root() {
        eprintln!("skipping {}: root bypasses permission checks", module_path!());
        return;
    }
    let (_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("durable.txt", b"initial version").unwrap();
    let snap0 = view.snapshot("Initial snapshot", false).unwrap();

    // Stage dirty files
    view.write_full_file("uncommitted.txt", b"precious dirty data").unwrap();
    view.write_full_file("durable.txt", b"overwritten dirty data").unwrap();
    assert_eq!(view.dirty_count(), 2);

    // Inject fault: make vault layers directory unwritable so write_layer_tar fails
    let layers_dir = mgr.vault_dir.join("layers");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&layers_dir, fs::Permissions::from_mode(0o500)).unwrap();
    }

    // Attempting snapshot must fail cleanly
    let snap_res = view.snapshot("Failing snapshot", false);
    assert!(snap_res.is_err());

    // Restore permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&layers_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Verify head was NOT advanced and dirty data remains fully intact in WAL and upper/
    assert_eq!(view.head_layer_id(), Some(snap0.layer_id.clone()));
    assert_eq!(view.dirty_count(), 2);
    assert_eq!(
        view.read("uncommitted.txt", 0, 100).unwrap(),
        b"precious dirty data"
    );
    assert_eq!(
        view.read("durable.txt", 0, 100).unwrap(),
        b"overwritten dirty data"
    );

    // Now a normal snapshot succeeds
    let snap1 = view.snapshot("Retried successful snapshot", false).unwrap();
    assert_ne!(snap1.layer_id, snap0.layer_id);
    assert_eq!(view.dirty_count(), 0);
}

#[test]
fn test_verified_backup_integrity_and_restore() {
    let (tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("docs/report.pdf", b"%PDF-1.4 sample content").unwrap();
    view.write_full_file("data.csv", b"id,val\n1,100\n2,200\n").unwrap();

    let backup_dest = tmp.path().join("external_backup");
    let report = view.backup(Some(&backup_dest)).unwrap();

    assert_eq!(report.view_name, "main");
    assert!(report.snapshot_taken.is_some());
    assert!(report.verified_layers >= 1);
    assert!(report.backup_manifest_path.exists());
    assert_eq!(report.synced_destination, Some(backup_dest.clone()));

    // Verify the backup destination is a valid, restorable vault
    let restore_cache = tmp.path().join("restore_cache");
    let restored_mgr =
        VaultManager::open_with_passphrase(backup_dest, restore_cache, "backup-pass").unwrap();
    let restored_view = restored_mgr.open_view("main").unwrap();

    assert_eq!(
        restored_view.read("docs/report.pdf", 0, 100).unwrap(),
        b"%PDF-1.4 sample content"
    );
    assert_eq!(
        restored_view.read("data.csv", 0, 100).unwrap(),
        b"id,val\n1,100\n2,200\n"
    );
}

#[test]
fn test_backup_fails_closed_on_corrupt_or_missing_layer() {
    let (_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("critical.dat", b"Critical bytes").unwrap();
    let snap = view.snapshot("Snap critical", false).unwrap();

    // 1. Missing layer file fails closed
    let tar_path = mgr.vault_dir.join("layers").join(format!("{}.tar", snap.layer_id));
    let backup_tar_path = mgr.vault_dir.join("layers").join(format!("{}.tar.bak", snap.layer_id));
    fs::rename(&tar_path, &backup_tar_path).unwrap();

    let res_missing = view.backup(None);
    assert!(res_missing.is_err(), "Backup must fail when a reachable layer tar is missing");

    // Restore file
    fs::rename(&backup_tar_path, &tar_path).unwrap();

    // 2. Corrupted / truncated layer file fails closed
    fs::write(&tar_path, b"Corrupted invalid tar header bytes").unwrap();

    let res_corrupt = view.backup(None);
    assert!(res_corrupt.is_err(), "Backup must fail when a reachable layer is corrupted");
}

#[test]
fn test_mode_b_stream_mode_backup_downloads_and_verifies_remote_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let backup_dest = tmp.path().join("backup_dest");

    let provider = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-mode-b-backup"));
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir, "pass123", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    mgr.set_stream_mode(true);

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("alpha.txt", b"alpha-payload").unwrap();
    let s1 = view.snapshot("S1", false).unwrap();
    view.write_full_file("beta.txt", b"beta-payload").unwrap();
    let s2 = view.snapshot("S2", false).unwrap();

    // Confirm zero local .tar files in stream mode before backup
    assert!(!vault_dir.join("layers").join(format!("{}.tar", s1.layer_id)).exists());
    assert!(!vault_dir.join("layers").join(format!("{}.tar", s2.layer_id)).exists());

    // Backup without external_dest still verifies remote layers via temp dir without writing local .tar
    let report_local = view.backup(None).unwrap();
    assert_eq!(report_local.verified_layers, 2);
    assert!(!vault_dir.join("layers").join(format!("{}.tar", s1.layer_id)).exists());
    assert!(!vault_dir.join("layers").join(format!("{}.tar", s2.layer_id)).exists());

    // Backup to external_dest streams missing remote .tar layers into backup_dest and verifies them
    let report_ext = view.backup(Some(&backup_dest)).unwrap();
    assert_eq!(report_ext.verified_layers, 2);
    assert!(backup_dest.join("tarfs.vault").is_file());
    assert!(backup_dest.join("heads").join("main.head.enc").is_file());
    assert!(backup_dest.join("layers").join(format!("{}.tar", s1.layer_id)).is_file());
    assert!(backup_dest.join("layers").join(format!("{}.tar", s2.layer_id)).is_file());
    assert!(backup_dest.join("layers").join(format!("{}.idx.enc", s1.layer_id)).is_file());
    assert!(backup_dest.join("layers").join(format!("{}.idx.enc", s2.layer_id)).is_file());
    assert!(!vault_dir.join("layers").join(format!("{}.tar", s1.layer_id)).exists());
}

#[test]
fn test_inspect_backup_and_restore_to_local_and_remote_target() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("doc.txt", b"important-backup-data").unwrap();
    view.snapshot("L1", false).unwrap();
    view.write_full_file("doc2.txt", b"second-layer-data").unwrap();
    view.snapshot("L2", false).unwrap();

    let backup_dir = tmp.path().join("verified_backup");
    view.backup(Some(&backup_dir)).unwrap();

    // 1. inspect_backup without decryption keys
    let info = VaultManager::inspect_backup(&backup_dir).unwrap();
    assert!(!info.vault_id.is_empty());
    assert_eq!(info.views, vec!["main".to_string()]);
    assert_eq!(info.layer_count, 2);
    assert!(info.has_complete_layer_pairs);
    assert!(!info.manifest_authenticated);
    assert_eq!(info.untrusted_manifest_layer_count, Some(2));
    assert!(info.untrusted_manifest_timestamp.is_some());

    // 2. Local restore + overwrite_allow guard
    let local_target = tmp.path().join("restored_local");
    let r_local = VaultManager::restore_backup_to_target(
        &backup_dir,
        &local_target,
        mgr.master_key(),
        None,
        false,
    )
    .unwrap();
    assert_eq!(r_local.restored_views, vec!["main".to_string()]);
    assert_eq!(r_local.restored_layers, 2);
    assert!(!r_local.published_to_remote);

    let err_overwrite = VaultManager::restore_backup_to_target(
        &backup_dir,
        &local_target,
        mgr.master_key(),
        None,
        false,
    )
    .expect_err("expected overwrite_allow=false to fail closed");
    assert!(err_overwrite.to_string().contains("already contains tarfs.vault"));

    let r_overwrite = VaultManager::restore_backup_to_target(
        &backup_dir,
        &local_target,
        mgr.master_key(),
        None,
        true,
    )
    .unwrap();
    assert_eq!(r_overwrite.restored_layers, 2);

    // 3. Cloud restore to a fresh remote provider
    let remote_dir = tmp.path().join("fresh_remote");
    let remote_provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));
    let cloud_local_target = tmp.path().join("restored_cloud_local");
    let r_cloud = VaultManager::restore_backup_to_target(
        &backup_dir,
        &cloud_local_target,
        mgr.master_key(),
        Some(remote_provider.as_ref()),
        false,
    )
    .unwrap();
    assert!(r_cloud.published_to_remote);
    assert_eq!(r_cloud.restored_layers, 2);

    // Verify a brand-new client can pull from the restored remote provider and read all files
    let client_vault = tmp.path().join("client_vault");
    let client_cache = tmp.path().join("client_cache");
    fs::create_dir_all(&client_vault).unwrap();
    let hdr_bytes = remote_provider.download_vault_header().unwrap().expect("vault header on remote");
    fs::write(client_vault.join("tarfs.vault"), hdr_bytes).unwrap();
    let client_mgr = VaultManager::open_with_passphrase(client_vault, client_cache, "backup-pass").unwrap();
    client_mgr.set_remote_provider(remote_provider.clone());
    let pulled = client_mgr.pull_view_from_provider("main", remote_provider.as_ref()).unwrap();
    assert_eq!(pulled.read("doc.txt", 0, 100).unwrap(), b"important-backup-data");
    assert_eq!(pulled.read("doc2.txt", 0, 100).unwrap(), b"second-layer-data");
}

#[test]
fn test_backup_repairs_corrupt_existing_destination_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("file.txt", b"verified-source-bytes").unwrap();
    let snap = view.snapshot("S1", false).unwrap();

    let backup_dir = tmp.path().join("reused_backup");
    view.backup(Some(&backup_dir)).unwrap();

    // Corrupt both the existing destination .tar and .idx.enc
    let dest_tar = backup_dir.join("layers").join(format!("{}.tar", snap.layer_id));
    let dest_idx = backup_dir.join("layers").join(format!("{}.idx.enc", snap.layer_id));
    fs::write(&dest_tar, b"corrupted-dest-tar").unwrap();
    fs::write(&dest_idx, b"corrupted-dest-idx").unwrap();

    // Re-running backup to the same destination must repair the corrupted artifacts
    let report = view.backup(Some(&backup_dir)).unwrap();
    assert_eq!(report.verified_layers, 1);

    let restored_dir = tmp.path().join("restored_after_repair");
    VaultManager::restore_backup_to_target(&backup_dir, &restored_dir, mgr.master_key(), None, false)
        .unwrap();
    let restored_mgr = VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("restored_cache"),
        "backup-pass",
    )
    .unwrap();
    let restored_view = restored_mgr.open_view("main").unwrap();
    assert_eq!(restored_view.read("file.txt", 0, 100).unwrap(), b"verified-source-bytes");
}

#[test]
fn test_restore_fails_closed_on_missing_parent_or_blob_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    // L1 creates blob.txt; L2 does zero-copy rename blob.txt -> renamed.txt (referencing L1's blob_layer_id);
    // L3 adds another file so L1 is both an ancestor and a cross-layer blob reference.
    view.write_full_file("blob.txt", b"cross-layer-blob-payload").unwrap();
    let s1 = view.snapshot("L1", false).unwrap();
    view.rename("blob.txt", "renamed.txt").unwrap();
    let _s2 = view.snapshot("L2 zero-copy rename", false).unwrap();
    view.write_full_file("extra.txt", b"extra").unwrap();
    let _s3 = view.snapshot("L3", false).unwrap();

    // Compact L2+L3 on top of L1? Even without compaction, removing L1 breaks parent closure,
    // and we can also test removing a cross-layer blob tar after compacting selected [L2, L3]
    // or directly removing L1.
    let backup_dir = tmp.path().join("backup");
    view.backup(Some(&backup_dir)).unwrap();

    // 1. Remove parent layer L1 tar -> restore must fail BEFORE writing target or publishing remote head
    let l1_tar = backup_dir.join("layers").join(format!("{}.tar", s1.layer_id));
    let l1_tar_bak = backup_dir.join("layers").join(format!("{}.tar.tmpbak", s1.layer_id));
    fs::rename(&l1_tar, &l1_tar_bak).unwrap();

    let target_local = tmp.path().join("target_missing_parent");
    let remote_dir = tmp.path().join("remote_missing_parent");
    let remote_provider = FilesystemRemoteStorageProvider::new(&remote_dir);
    let err = VaultManager::restore_backup_to_target(
        &backup_dir,
        &target_local,
        mgr.master_key(),
        Some(&remote_provider),
        false,
    )
    .expect_err("expected restore to fail when parent tar is missing");
    assert!(
        err.to_string().contains("missing required layer archive"),
        "Unexpected error: {err:#}"
    );
    assert!(!target_local.join("tarfs.vault").exists(), "target must not be materialized");
    assert!(
        remote_provider.list_view_heads("main").unwrap().is_empty(),
        "remote head must not be published"
    );

    // 2. Clone a branch, commit a file on it, merge into main (creating a cross-layer
    //    `blob_layer_id` reference to the branch layer), back up, and remove that blob tar.
    fs::rename(&l1_tar_bak, &l1_tar).unwrap();
    let feat = mgr.clone_view("main", "feat").unwrap();
    feat.write_full_file("feat_blob.txt", b"branch-blob-payload").unwrap();
    let feat_snap = feat.snapshot("Feat L1", false).unwrap();
    view.merge_from("feat").unwrap();
    view.snapshot("Merge feat", false).unwrap();

    let backup_merged = tmp.path().join("backup_merged");
    mgr.open_view("main").unwrap().backup(Some(&backup_merged)).unwrap();

    fs::remove_file(
        backup_merged
            .join("layers")
            .join(format!("{}.tar", feat_snap.layer_id)),
    )
    .unwrap();
    let target_blob = tmp.path().join("target_missing_blob");
    let err_blob = VaultManager::restore_backup_to_target(
        &backup_merged,
        &target_blob,
        mgr.master_key(),
        None,
        false,
    )
    .expect_err("expected restore to fail when referenced branch/blob tar is missing");
    assert!(
        err_blob.to_string().contains("missing required layer archive"),
        "Unexpected error: {err_blob:#}"
    );
    assert!(!target_blob.join("tarfs.vault").exists(), "target must not be materialized");
}

#[test]
fn test_inspect_backup_marks_manifest_claims_untrusted_and_restore_rejects_tamper() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("secret.txt", b"secret-content").unwrap();
    let snap = view.snapshot("S1", false).unwrap();

    let backup_dir = tmp.path().join("tampered_backup");
    view.backup(Some(&backup_dir)).unwrap();

    // Tamper with the unsigned manifest to claim 99 verified_layers
    for entry in fs::read_dir(backup_dir.join("backups")).unwrap() {
        let entry = entry.unwrap();
        let fake = serde_json::json!({
            "view_name": "main",
            "head_layer_id": snap.layer_id,
            "verified_layers": 99,
            "timestamp": "2099-01-01T00:00:00Z"
        });
        fs::write(entry.path(), serde_json::to_vec_pretty(&fake).unwrap()).unwrap();
    }
    // Remove the .tar file so on-disk layer pairs are incomplete
    fs::remove_file(backup_dir.join("layers").join(format!("{}.tar", snap.layer_id))).unwrap();

    let info = VaultManager::inspect_backup(&backup_dir).unwrap();
    assert!(!info.manifest_authenticated);
    assert!(!info.has_complete_layer_pairs);
    assert_eq!(info.layer_count, 0);
    assert_eq!(info.untrusted_manifest_layer_count, Some(99));
    assert_eq!(
        info.untrusted_manifest_timestamp.as_deref(),
        Some("2099-01-01T00:00:00Z")
    );

    // Keyed restore must still fail closed!
    let target = tmp.path().join("target_tampered");
    assert!(
        VaultManager::restore_backup_to_target(&backup_dir, &target, mgr.master_key(), None, false)
            .is_err()
    );
}

#[test]
fn test_multi_view_stream_mode_backup_includes_all_views_and_prunes_stale_dest_heads() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let backup_dest = tmp.path().join("multi_view_backup");

    let provider = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-s3-20"));
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir, "pass123", None).unwrap();
    mgr.set_remote_provider(provider);
    mgr.set_stream_mode(true);

    let main_view = mgr.open_view("main").unwrap();
    main_view.write_full_file("main.txt", b"main-v1").unwrap();
    main_view.snapshot("Main L1", false).unwrap();

    let feat_view = mgr.clone_view("main", "feature").unwrap();
    feat_view.write_full_file("feat.txt", b"feature-only-remote-layer").unwrap();
    feat_view.snapshot("Feature L1", false).unwrap();

    let del_view = mgr.clone_view("main", "deleted_view").unwrap();
    del_view.write_full_file("del.txt", b"stale-view-data").unwrap();
    del_view.snapshot("Deleted L1", false).unwrap();
    drop(del_view);

    // First backup exports all 3 views and their remote-only layer closures
    let report1 = main_view.backup(Some(&backup_dest)).unwrap();
    assert_eq!(report1.verified_layers, 3);
    let info1 = VaultManager::inspect_backup(&backup_dest).unwrap();
    assert_eq!(
        info1.views,
        vec![
            "deleted_view".to_string(),
            "feature".to_string(),
            "main".to_string()
        ]
    );

    // Delete `deleted_view` and re-run backup to the same destination
    mgr.delete_view("deleted_view").unwrap();
    let report2 = main_view.backup(Some(&backup_dest)).unwrap();
    assert_eq!(report2.verified_layers, 2);

    // Stale `deleted_view.head.enc` must be removed from `backup_dest/heads/`
    assert!(!backup_dest.join("heads").join("deleted_view.head.enc").exists());
    let info2 = VaultManager::inspect_backup(&backup_dest).unwrap();
    assert_eq!(info2.views, vec!["feature".to_string(), "main".to_string()]);

    // Restoring `backup_dest` succeeds with exactly ["feature", "main"] and all files readable
    let restored_dir = tmp.path().join("restored_multi");
    let restore = VaultManager::restore_backup_to_target(
        &backup_dest,
        &restored_dir,
        mgr.master_key(),
        None,
        false,
    )
    .unwrap();
    assert_eq!(
        restore.restored_views,
        vec!["feature".to_string(), "main".to_string()]
    );
    assert_eq!(restore.restored_layers, 2);

    let restored_mgr = VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("restored_cache"),
        "pass123",
    )
    .unwrap();
    assert_eq!(
        restored_mgr.open_view("main").unwrap().read("main.txt", 0, 100).unwrap(),
        b"main-v1"
    );
    assert_eq!(
        restored_mgr
            .open_view("feature")
            .unwrap()
            .read("feat.txt", 0, 100)
            .unwrap(),
        b"feature-only-remote-layer"
    );
}

#[test]
fn test_failed_backup_refresh_preserves_prior_valid_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let (_src_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("v1.txt", b"known-good-v1").unwrap();
    let s1 = view.snapshot("L1", false).unwrap();

    // 1. Create a valid external backup at `backup_dest`
    let backup_dest = tmp.path().join("external_backup");
    let r1 = view.backup(Some(&backup_dest)).unwrap();
    assert_eq!(r1.verified_layers, 1);

    // 2. Advance vault with L2, then corrupt/remove L2.tar in source vault so the
    //    backup refresh fails before swap
    view.write_full_file("v2.txt", b"v2-incomplete").unwrap();
    let s2 = view.snapshot("L2", false).unwrap();
    fs::remove_file(mgr.vault_dir.join("layers").join(format!("{}.tar", s2.layer_id))).unwrap();

    let err = view
        .backup(Some(&backup_dest))
        .expect_err("expected backup refresh to fail when L2.tar is missing");
    assert!(
        err.to_string().contains("Backup verification failed"),
        "Unexpected error: {err:#}"
    );

    // 3. Prior valid backup at `backup_dest` must remain intact and fully restorable!
    let info = VaultManager::inspect_backup(&backup_dest).unwrap();
    assert_eq!(info.layer_count, 1);
    assert!(info.has_complete_layer_pairs);
    assert!(backup_dest
        .join("layers")
        .join(format!("{}.tar", s1.layer_id))
        .is_file());

    // No leftover staging or .old directories in parent
    for entry in fs::read_dir(tmp.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.contains(".staging_") && !name.contains(".old_"),
            "Unexpected leftover staging directory: {name}"
        );
    }

    let restored_dir = tmp.path().join("restored_prior");
    VaultManager::restore_backup_to_target(&backup_dest, &restored_dir, mgr.master_key(), None, false)
        .unwrap();
    let restored_mgr = VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("restored_cache"),
        "backup-pass",
    )
    .unwrap();
    assert_eq!(
        restored_mgr.open_view("main").unwrap().read("v1.txt", 0, 100).unwrap(),
        b"known-good-v1"
    );
}
