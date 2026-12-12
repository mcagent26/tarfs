//! Integration tests for the Virtual `.tarfs/` Control and Merge Namespace.
//!
//! Requirement:
//! "Test read-only/status/conflicts contents, xattr get/set validation, `.tarfs/ctl`
//! commands, permissions, invalid commands, and that virtual paths cannot shadow or
//! mutate real user paths."
#![allow(clippy::disallowed_methods)]

use serde_json::Value;
use tarfs_vfs::*;

fn setup_vault() -> (tempfile::TempDir, std::sync::Arc<VaultManager>) {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "virt-pass", None).unwrap();
    (tmp, mgr)
}

#[test]
fn test_virtual_status_and_conflicts_json() {
    let (_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    // 1. Initial status.json
    let status_bytes = view.read(".tarfs/status.json", 0, 1024).unwrap();
    let status_json: Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_json["view_name"], "main");
    assert_eq!(status_json["dirty_count"], 0);
    assert_eq!(status_json["conflict_count"], 0);

    // 2. Modify dirty files
    view.write_full_file("f1.txt", b"1").unwrap();
    view.write_full_file("f2.txt", b"2").unwrap();

    let status_bytes2 = view.read(".tarfs/status.json", 0, 1024).unwrap();
    let status_json2: Value = serde_json::from_slice(&status_bytes2).unwrap();
    assert_eq!(status_json2["dirty_count"], 2);

    // 3. conflicts.json when conflicts exist
    let _snap = view.snapshot("Snap 1", false).unwrap();
    let laptop = mgr.clone_view("main", "laptop").unwrap();

    view.write_full_file("conflict.txt", b"main version").unwrap();
    let main_snap = view.snapshot("Main snap", false).unwrap();

    laptop.write_full_file("conflict.txt", b"laptop version").unwrap();
    laptop.snapshot("Laptop snap", false).unwrap();

    view.merge_from("laptop").unwrap();

    let conflicts_bytes = view.read(".tarfs/merge/conflicts.json", 0, 4096).unwrap();
    let conflicts_json: Value = serde_json::from_slice(&conflicts_bytes).unwrap();
    assert!(conflicts_json.is_array());
    assert_eq!(conflicts_json.as_array().unwrap().len(), 1);
    assert_eq!(conflicts_json[0]["path"], "conflict.txt");
    assert_eq!(conflicts_json[0]["kind"], "add_add");

    // Virtual status shows conflict count = 1
    let status_bytes3 = view.read(".tarfs/status.json", 0, 1024).unwrap();
    let status_json3: Value = serde_json::from_slice(&status_bytes3).unwrap();
    assert_eq!(status_json3["conflict_count"], 1);
    assert_eq!(status_json3["pending_merge_source"], "laptop");
    assert_eq!(status_json3["head_layer_id"], main_snap.layer_id);
}

#[test]
fn test_virtual_ctl_commands() {
    let (_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("doc.md", b"# Documentation").unwrap();

    // 1. Snapshot via .tarfs/ctl
    view.write(".tarfs/ctl", 0, b"snapshot:Snapshot via ctl node").unwrap();
    assert_eq!(view.dirty_count(), 0);
    assert!(view.head_layer_id().is_some());

    // 2. Clone via .tarfs/ctl
    view.write(".tarfs/ctl", 0, b"clone:staging_view").unwrap();
    let views = mgr.list_views().unwrap();
    assert!(views.iter().any(|v| v.view_name == "staging_view"));

    let staging_view = mgr.open_view("staging_view").unwrap();
    assert_eq!(staging_view.head_layer_id(), view.head_layer_id());

    // 3. Backup via .tarfs/ctl
    view.write(".tarfs/ctl", 0, b"backup").unwrap();
    let backups_dir = mgr.vault_dir.join("backups");
    assert!(backups_dir.exists());

    // 4. Invalid control command returns error
    assert!(view.write(".tarfs/ctl", 0, b"invalid_command_action").is_err());
}

#[test]
fn test_virtual_namespace_read_only_and_protection() {
    let (_tmp, mgr) = setup_vault();
    let view = mgr.open_view("main").unwrap();

    // Writing to virtual files other than .tarfs/ctl returns EACCES
    assert!(view.write(".tarfs/status.json", 0, b"hack").is_err());
    assert!(view.write(".tarfs/merge/conflicts.json", 0, b"hack").is_err());
    assert!(view.write_full_file(".tarfs/custom.txt", b"hack").is_err());

    // Cannot mkdir inside .tarfs
    assert!(view.mkdir(".tarfs", 0o755).is_err());
    assert!(view.mkdir(".tarfs/sub", 0o755).is_err());

    // Cannot unlink .tarfs control files
    assert!(view.unlink(".tarfs/ctl").is_err());
    assert!(view.unlink(".tarfs/status.json").is_err());

    // Cannot rename to or from .tarfs
    assert!(view.rename(".tarfs/status.json", "status.json").is_err());
    assert!(view.rename("test.txt", ".tarfs/test.txt").is_err());

    // Readdir on virtual directories
    let tarfs_entries = view.readdir(".tarfs").unwrap();
    let names: Vec<String> = tarfs_entries.into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"status.json".to_string()));
    assert!(names.contains(&"ctl".to_string()));
    assert!(names.contains(&"merge".to_string()));
}
