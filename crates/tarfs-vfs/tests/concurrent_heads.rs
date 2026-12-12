//! Integration tests for Concurrent Head Updates and Divergent Branch Preservation.
//!
//! Requirement:
//! "Simulate two devices advancing the same named view from a common head.
//! Verify the storage protocol detects divergent updates and preserves both DAG tips
//! for merge instead of silently overwriting a head; document whether cloud-provider
//! conflict copies are required."
#![allow(clippy::disallowed_methods)]

use tarfs_vfs::*;

#[test]
fn test_concurrent_head_updates_detect_divergence_and_preserve_tips() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache1 = tmp.path().join("cache_device1");
    let cache2 = tmp.path().join("cache_device2");

    // Initialize vault with shared base commit on "main"
    let mgr1 = VaultManager::init_vault(vault_dir.clone(), cache1, "shared-pass", None).unwrap();
    let dev1_main = mgr1.open_view("main").unwrap();
    dev1_main.write_full_file("base.txt", b"Base commit bytes").unwrap();
    let snap_base = dev1_main.snapshot("Base commit L0", false).unwrap();
    assert!(snap_base.divergent_view.is_none());

    // Device 2 loads the vault at the exact same base state L0
    let mgr2 = VaultManager::open_with_passphrase(vault_dir.clone(), cache2, "shared-pass").unwrap();
    let dev2_main = mgr2.open_view("main").unwrap();
    assert_eq!(dev2_main.head_layer_id(), Some(snap_base.layer_id.clone()));

    // Device 1 advances "main" to Layer 1
    dev1_main
        .write_full_file("device1_work.txt", b"Work done on device 1")
        .unwrap();
    let snap_dev1 = dev1_main.snapshot("Device 1 commit L1", false).unwrap();
    assert!(snap_dev1.divergent_view.is_none());
    assert_eq!(dev1_main.head_layer_id(), Some(snap_dev1.layer_id.clone()));

    // Meanwhile, Device 2 (unaware of Device 1's commit, with expected parent still L0)
    // attempts to commit to "main"
    dev2_main
        .write_full_file("device2_work.txt", b"Work done on device 2")
        .unwrap();
    let snap_dev2_err = dev2_main.snapshot("Device 2 commit L2", false).unwrap_err();
    assert!(
        snap_dev2_err.to_string().contains("Concurrent head update conflict"),
        "Expected concurrent head conflict error, got: {snap_dev2_err}"
    );

    // The winner's head (Device 1's commit) is preserved on disk without replacement
    let on_disk_head = tarfs_tar::ViewHead::load(
        &vault_dir,
        "main",
        &mgr1.header.unlock_with_passphrase("shared-pass").unwrap(),
    )
    .unwrap();
    assert_eq!(on_disk_head.head_layer_id, Some(snap_dev1.layer_id.clone()));

    // Device 2's dirty work was preserved without data loss
    assert!(dev2_main.dirty_count() > 0);
    assert_eq!(
        dev2_main.read("device2_work.txt", 0, 100).unwrap(),
        b"Work done on device 2"
    );

    // Device 2 can clone to an isolated branch or merge once updated
    let dev2_branch = dev2_main.clone_to("branch_dev2").unwrap();
    assert_eq!(dev2_branch.head_layer_id(), Some(snap_base.layer_id.clone()));
    dev2_branch
        .write_full_file("device2_work.txt", b"Work done on device 2")
        .unwrap();
    let snap_dev2 = dev2_branch.snapshot("Device 2 branch commit L2", false).unwrap();

    // Now 3-way merge Device 2's branch head into Device 1's main view
    let merge_report = dev1_main.merge_from_head(&snap_dev2.layer_id, None).unwrap();
    assert_eq!(merge_report.lca_layer_id, Some(snap_base.layer_id));
    assert!(merge_report
        .auto_merged_paths
        .contains(&"device2_work.txt".to_string()));
    assert!(merge_report.conflict_paths.is_empty());

    // Snapshot the merge commit
    let merge_snap = dev1_main.snapshot("Merge sibling head from device 2", false).unwrap();
    assert_eq!(merge_snap.parents.len(), 2);
    assert_eq!(merge_snap.parents[0], snap_dev1.layer_id);
    assert_eq!(merge_snap.parents[1], snap_dev2.layer_id);

    // Both files are present and verified in main
    assert_eq!(
        dev1_main.read("device1_work.txt", 0, 100).unwrap(),
        b"Work done on device 1"
    );
    assert_eq!(
        dev1_main.read("device2_work.txt", 0, 100).unwrap(),
        b"Work done on device 2"
    );
    assert_eq!(
        dev1_main.read("base.txt", 0, 100).unwrap(),
        b"Base commit bytes"
    );
}

#[test]
fn test_genuinely_overlapping_concurrent_snapshots_fail_safely() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache1 = tmp.path().join("cache1");
    let cache2 = tmp.path().join("cache2");

    let mgr1 = VaultManager::init_vault(vault_dir.clone(), cache1, "secret", None).unwrap();
    let v1 = mgr1.open_view("main").unwrap();
    v1.write_full_file("base.txt", b"base").unwrap();
    let base_snap = v1.snapshot("base", false).unwrap();

    let mgr2 = VaultManager::open_with_passphrase(vault_dir.clone(), cache2, "secret").unwrap();
    let v2 = mgr2.open_view("main").unwrap();

    // Both views prepare dirty work from the same base
    v1.write_full_file("file1.txt", b"from view 1").unwrap();
    v2.write_full_file("file2.txt", b"from view 2").unwrap();

    // Spawn two threads to snapshot concurrently
    let t1 = std::thread::spawn(move || v1.snapshot("commit 1", false));
    let t2 = std::thread::spawn(move || v2.snapshot("commit 2", false));

    let res1 = t1.join().unwrap();
    let res2 = t2.join().unwrap();

    // Exactly one must succeed and exactly one must fail with conflict
    let (winner, loser_err) = match (res1, res2) {
        (Ok(rep), Err(e)) => (rep, e),
        (Err(e), Ok(rep)) => (rep, e),
        (Ok(_), Ok(_)) => panic!("Both concurrent snapshots unexpectedly succeeded!"),
        (Err(e1), Err(e2)) => panic!("Both failed: {e1:?} / {e2:?}"),
    };

    assert!(
        loser_err.to_string().contains("Concurrent head update conflict"),
        "Unexpected error: {loser_err}"
    );

    // On-disk head is the winner's head
    let key = mgr1.header.unlock_with_passphrase("secret").unwrap();
    let disk_head = tarfs_tar::ViewHead::load(&vault_dir, "main", &key).unwrap();
    assert_eq!(disk_head.head_layer_id, Some(winner.layer_id));
    assert_ne!(disk_head.head_layer_id, Some(base_snap.layer_id));
}
