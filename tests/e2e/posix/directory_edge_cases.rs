//! POSIX directory semantics, ENOTEMPTY, circular rename EINVAL, and deep tree E2E tests.

use crate::common::assertions::assert_file_bytes;
use crate::common::harness::EphemeralVaultHarness;
use std::fs;

#[test]
fn test_posix_directory_rename_enotempty_and_circular_einval() {
    let harness = EphemeralVaultHarness::new("e2e-posix-dir-err").unwrap();

    harness.view().mkdir("dir_a", 0o755).unwrap();
    harness.view().mkdir("dir_b", 0o755).unwrap();
    harness
        .view()
        .write_full_file("dir_a/file1.txt", b"alpha")
        .unwrap();
    harness
        .view()
        .write_full_file("dir_b/file2.txt", b"beta")
        .unwrap();
    harness.view().snapshot("seed two non-empty dirs", false).unwrap();

    // 1. Renaming a directory onto an existing non-empty directory must fail (ENOTEMPTY).
    let err_nonempty = harness
        .view()
        .rename("dir_a", "dir_b")
        .expect_err("rename over non-empty directory must fail");
    let msg_nonempty = err_nonempty.to_string();
    assert!(
        msg_nonempty.contains("ENOTEMPTY") || msg_nonempty.to_lowercase().contains("not empty"),
        "expected ENOTEMPTY error, got: {msg_nonempty}"
    );

    // 2. Renaming a directory into its own subdirectory must fail (EINVAL).
    let err_circular = harness
        .view()
        .rename("dir_a", "dir_a/sub/nested")
        .expect_err("circular rename into own subtree must fail");
    let msg_circular = err_circular.to_string();
    assert!(
        msg_circular.contains("EINVAL") || msg_circular.to_lowercase().contains("subdirectory"),
        "expected EINVAL/subdirectory error, got: {msg_circular}"
    );

    // Original contents remain intact.
    assert_eq!(harness.view().read("dir_a/file1.txt", 0, 16).unwrap(), b"alpha");
    assert_eq!(harness.view().read("dir_b/file2.txt", 0, 16).unwrap(), b"beta");
}

#[test]
fn test_posix_deep_directory_hierarchy_55_levels_and_resurrection() {
    let mut harness = EphemeralVaultHarness::new("e2e-posix-deep-dir").unwrap();

    // 1. Build a 55-level nested directory hierarchy on the live mount.
    let mut deep_rel = String::new();
    for level in 1..=55 {
        if !deep_rel.is_empty() {
            deep_rel.push('/');
        }
        deep_rel.push_str(&format!("d{level:02}"));
    }
    let deep_dir = harness.mount_dir().join(&deep_rel);
    fs::create_dir_all(&deep_dir).unwrap();
    let leaf_file = deep_dir.join("leaf.txt");
    fs::write(&leaf_file, b"deep-leaf-payload").unwrap();

    harness.sync_and_snapshot("55-level deep tree").unwrap();
    harness.remount_fresh().unwrap();

    assert_file_bytes(
        &harness.mount_dir().join(&deep_rel).join("leaf.txt"),
        b"deep-leaf-payload",
    );

    // 2. Delete the entire subtree and commit snapshot 2.
    fs::remove_dir_all(harness.mount_dir().join("d01")).unwrap();
    harness.sync_and_snapshot("delete deep subtree").unwrap();
    harness.remount_fresh().unwrap();

    assert!(!harness.mount_dir().join("d01").exists());

    // 3. Resurrect a shallower subtree under d01/d02 without reviving deleted deeper children.
    fs::create_dir_all(harness.mount_dir().join("d01/d02")).unwrap();
    fs::write(
        harness.mount_dir().join("d01/d02/resurrected.txt"),
        b"phoenix",
    )
    .unwrap();
    harness.sync_and_snapshot("resurrect d01/d02").unwrap();
    harness.remount_fresh().unwrap();

    assert_file_bytes(
        &harness.mount_dir().join("d01/d02/resurrected.txt"),
        b"phoenix",
    );
    assert!(!harness.mount_dir().join("d01/d02/d03").exists());
}
