//! Comprehensive tests for the 3-Way DAG Merge Matrix, Conflict Classifications,
//! Unrelated Histories, Repeated Merges, and all Resolution Mechanisms.
#![allow(clippy::disallowed_methods)]

use tarfs_vfs::*;

fn setup_vault_with_base() -> (tempfile::TempDir, std::sync::Arc<VaultManager>, SnapshotReport) {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "merge-pass", None).unwrap();
    let main = mgr.open_view("main").unwrap();

    main.write_full_file("base_common.txt", b"common base content").unwrap();
    main.write_full_file("to_modify.txt", b"base before modification").unwrap();
    main.write_full_file("to_delete_on_b.txt", b"will be deleted on branch B").unwrap();
    main.write_full_file("to_delete_on_a.txt", b"will be deleted on branch A").unwrap();
    main.write_full_file("script.sh", b"#!/bin/sh\necho test\n").unwrap();
    main.chmod("script.sh", 0o644).unwrap();

    let base_snap = main.snapshot("Base Commit", false).unwrap();
    (tmp, mgr, base_snap)
}

#[test]
fn test_merge_add_add_identical_and_conflicting() {
    let (_tmp, mgr, _base_snap) = setup_vault_with_base();
    let main = mgr.open_view("main").unwrap();
    let feat = mgr.clone_view("main", "feat").unwrap();

    // Both branches add "same.txt" with exact identical content
    main.write_full_file("same.txt", b"Identical add bytes").unwrap();
    main.snapshot("Main add same.txt", false).unwrap();

    feat.write_full_file("same.txt", b"Identical add bytes").unwrap();
    // Both branches add "diff.txt" with differing content
    feat.write_full_file("diff.txt", b"Feature version of diff").unwrap();
    feat.snapshot("Feat add same.txt and diff.txt", false).unwrap();

    main.write_full_file("diff.txt", b"Main version of diff").unwrap();
    main.snapshot("Main add diff.txt", false).unwrap();

    let report = main.merge_from("feat").unwrap();

    // same.txt should be cleanly auto-merged without conflict
    assert!(!report.conflict_paths.contains(&"same.txt".to_string()));
    assert_eq!(main.read("same.txt", 0, 100).unwrap(), b"Identical add bytes");

    // diff.txt must trigger an AddAdd conflict
    assert!(report.conflict_paths.contains(&"diff.txt".to_string()));
    let conflicts = main.conflicts();
    let diff_conflict = conflicts.iter().find(|c| c.path == "diff.txt").unwrap();
    assert_eq!(diff_conflict.kind, ConflictKind::AddAdd);
}

#[test]
fn test_merge_modify_modify_identical_and_conflicting() {
    let (_tmp, mgr, _base_snap) = setup_vault_with_base();
    let main = mgr.open_view("main").unwrap();
    let feat = mgr.clone_view("main", "feat").unwrap();

    // Both modify "base_common.txt" with identical edits
    main.write_full_file("base_common.txt", b"Identical update").unwrap();
    // Both modify "to_modify.txt" with differing edits
    main.write_full_file("to_modify.txt", b"Main diverging edits").unwrap();
    main.snapshot("Main modifications", false).unwrap();

    feat.write_full_file("base_common.txt", b"Identical update").unwrap();
    feat.write_full_file("to_modify.txt", b"Feat diverging edits").unwrap();
    feat.snapshot("Feat modifications", false).unwrap();

    let report = main.merge_from("feat").unwrap();

    // base_common.txt resolved cleanly
    assert!(!report.conflict_paths.contains(&"base_common.txt".to_string()));
    assert_eq!(
        main.read("base_common.txt", 0, 100).unwrap(),
        b"Identical update"
    );

    // to_modify.txt is ModifyModify conflict
    assert!(report.conflict_paths.contains(&"to_modify.txt".to_string()));
    let conflicts = main.conflicts();
    let mod_conflict = conflicts.iter().find(|c| c.path == "to_modify.txt").unwrap();
    assert_eq!(mod_conflict.kind, ConflictKind::ModifyModify);
}

#[test]
fn test_merge_modify_delete_both_directions() {
    let (_tmp, mgr, _base_snap) = setup_vault_with_base();
    let main = mgr.open_view("main").unwrap();
    let feat = mgr.clone_view("main", "feat").unwrap();

    // Direction 1: Modified on main, deleted on feat
    main.write_full_file("to_delete_on_b.txt", b"Modified on main before delete").unwrap();
    // Direction 2: Deleted on main, modified on feat
    main.unlink("to_delete_on_a.txt").unwrap();
    main.snapshot("Main changes for delete tests", false).unwrap();

    feat.unlink("to_delete_on_b.txt").unwrap();
    feat.write_full_file("to_delete_on_a.txt", b"Modified on feat while main deleted").unwrap();
    feat.snapshot("Feat changes for delete tests", false).unwrap();

    let report = main.merge_from("feat").unwrap();

    assert!(report.conflict_paths.contains(&"to_delete_on_b.txt".to_string()));
    assert!(report.conflict_paths.contains(&"to_delete_on_a.txt".to_string()));

    let conflicts = main.conflicts();
    let c1 = conflicts.iter().find(|c| c.path == "to_delete_on_b.txt").unwrap();
    assert_eq!(c1.kind, ConflictKind::ModifyDelete);

    let c2 = conflicts.iter().find(|c| c.path == "to_delete_on_a.txt").unwrap();
    assert_eq!(c2.kind, ConflictKind::DeleteModify);
}

#[test]
fn test_merge_metadata_only_changes() {
    let (_tmp, mgr, _base_snap) = setup_vault_with_base();
    let main = mgr.open_view("main").unwrap();
    let feat = mgr.clone_view("main", "feat").unwrap();

    // feat changes mode on script.sh from 0o644 to 0o755; main does not touch it
    feat.chmod("script.sh", 0o755).unwrap();
    feat.snapshot("Feat chmod script", false).unwrap();

    let report = main.merge_from("feat").unwrap();
    assert!(report.auto_merged_paths.contains(&"script.sh".to_string()));
    assert_eq!(main.getattr("script.sh").unwrap().mode, 0o755);
}

#[test]
fn test_merge_unrelated_histories() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();

    let main = mgr.open_view("main").unwrap();
    main.write_full_file("main_unrelated.txt", b"Created on main root").unwrap();
    main.write_full_file("collide.txt", b"Main collide version").unwrap();
    main.snapshot("Main root commit", false).unwrap();

    // Initialize another view with an independent root commit (unrelated history)
    let other = mgr.open_view("other").unwrap();
    other.write_full_file("other_unrelated.txt", b"Created on other root").unwrap();
    other.write_full_file("collide.txt", b"Other collide version").unwrap();
    other.snapshot("Other root commit", false).unwrap();

    let report = main.merge_from("other").unwrap();
    assert!(report.lca_layer_id.is_none()); // No common ancestor!
    assert!(report
        .auto_merged_paths
        .contains(&"other_unrelated.txt".to_string()));
    assert!(report.conflict_paths.contains(&"collide.txt".to_string()));

    assert_eq!(
        main.read("other_unrelated.txt", 0, 100).unwrap(),
        b"Created on other root"
    );
    assert_eq!(
        main.read("main_unrelated.txt", 0, 100).unwrap(),
        b"Created on main root"
    );
}

#[test]
fn test_all_conflict_resolutions() {
    let (_tmp, mgr, _base_snap) = setup_vault_with_base();
    let main = mgr.open_view("main").unwrap();
    let feat = mgr.clone_view("main", "feat").unwrap();

    main.write_full_file("c_local.txt", b"Local version of c_local").unwrap();
    main.write_full_file("c_incoming.txt", b"Local version of c_incoming").unwrap();
    main.write_full_file("c_both.txt", b"Local version of c_both").unwrap();
    main.write_full_file("c_unlink.txt", b"Local version of c_unlink").unwrap();
    main.write_full_file("c_xattr.txt", b"Local version of c_xattr").unwrap();
    main.snapshot("Main commit conflicting files", false).unwrap();

    feat.write_full_file("c_local.txt", b"Incoming version of c_local").unwrap();
    feat.write_full_file("c_incoming.txt", b"Incoming version of c_incoming").unwrap();
    feat.write_full_file("c_both.txt", b"Incoming version of c_both").unwrap();
    feat.write_full_file("c_unlink.txt", b"Incoming version of c_unlink").unwrap();
    feat.write_full_file("c_xattr.txt", b"Incoming version of c_xattr").unwrap();
    feat.snapshot("Feat commit conflicting files", false).unwrap();

    main.merge_from("feat").unwrap();
    assert_eq!(main.conflicts().len(), 5);

    // Snapshot is gated while conflicts exist unless force=true
    assert!(main.snapshot("Blocked snapshot", false).is_err());

    // 1. Resolve via API: Local
    main.resolve_conflict("c_local.txt", ConflictResolution::Local).unwrap();
    assert_eq!(main.read("c_local.txt", 0, 100).unwrap(), b"Local version of c_local");

    // 2. Resolve via API: Incoming
    main.resolve_conflict("c_incoming.txt", ConflictResolution::Incoming).unwrap();
    assert_eq!(
        main.read("c_incoming.txt", 0, 100).unwrap(),
        b"Incoming version of c_incoming"
    );

    // 3. Resolve via API: Both
    main.resolve_conflict("c_both.txt", ConflictResolution::Both).unwrap();
    assert_eq!(main.read("c_both.txt", 0, 100).unwrap(), b"Local version of c_both");
    assert_eq!(
        main.read("c_both.txt.incoming-feat", 0, 100).unwrap(),
        b"Incoming version of c_both"
    );

    // 4. Resolve via POSIX unlink on .tarfs/merge/incoming/<path>
    assert_eq!(
        main.read(".tarfs/merge/incoming/c_unlink.txt", 0, 100).unwrap(),
        b"Incoming version of c_unlink"
    );
    main.unlink(".tarfs/merge/incoming/c_unlink.txt").unwrap();
    assert_eq!(main.read("c_unlink.txt", 0, 100).unwrap(), b"Local version of c_unlink");

    // 5. Resolve via xattr user.tarfs.resolve = "incoming"
    main.setxattr("c_xattr.txt", "user.tarfs.resolve", b"incoming").unwrap();
    assert_eq!(
        main.read("c_xattr.txt", 0, 100).unwrap(),
        b"Incoming version of c_xattr"
    );

    // All conflicts resolved!
    assert!(main.conflicts().is_empty());

    // Merge snapshot succeeds and records both parents
    let merge_snap = main.snapshot("Merge snapshot resolved", false).unwrap();
    assert_eq!(merge_snap.parents.len(), 2);
}

#[test]
fn test_repeated_merges() {
    let (_tmp, mgr, _base_snap) = setup_vault_with_base();
    let main = mgr.open_view("main").unwrap();
    let feat = mgr.clone_view("main", "feat").unwrap();

    feat.write_full_file("feat_feature1.txt", b"Feature 1").unwrap();
    feat.snapshot("Feat commit 1", false).unwrap();

    // First merge
    main.merge_from("feat").unwrap();
    let snap_m1 = main.snapshot("Merge feat into main (first)", false).unwrap();

    // Second work on feat
    feat.write_full_file("feat_feature2.txt", b"Feature 2").unwrap();
    feat.snapshot("Feat commit 2", false).unwrap();

    // Second merge: LCA is now the first merge commit!
    let report2 = main.merge_from("feat").unwrap();
    assert_eq!(report2.lca_layer_id, Some(snap_m1.parents[1].clone()));
    assert!(report2
        .auto_merged_paths
        .contains(&"feat_feature2.txt".to_string()));
    assert!(report2.conflict_paths.is_empty());

    main.snapshot("Merge feat into main (second)", false).unwrap();
    assert_eq!(
        main.read("feat_feature2.txt", 0, 100).unwrap(),
        b"Feature 2"
    );
}
