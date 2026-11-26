//! Concurrent conflicting edits, `.tarfs/merge/` inspection, and conflict resolution E2E test (`multi_conflict`).

use std::fs;
use std::sync::Arc;
use tarfs_vfs::{ConflictResolution, FilesystemRemoteStorageProvider, VaultManager};

#[test]
fn test_multi_client_conflict_detection_virtual_namespace_and_resolutions() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote_conflict_cloud");
    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir).with_confirmed_durability(true),
    );
    let passphrase = "e2e-conflict-secret";

    // 1. Client A initializes vault with config.toml and app.env.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a
        .write_full_file("config.toml", b"port = 8080\nmode = base\n")
        .unwrap();
    view_a
        .write_full_file("app.env", b"ENV=base\n")
        .unwrap();
    view_a.snapshot("base config", false).unwrap();

    // 2. Client B pairs and pulls base snapshot.
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let view_b = mgr_b.pull_view_from_provider("main", provider.as_ref()).unwrap();

    // 3. Concurrent conflicting edits on both config.toml and app.env.
    view_a
        .write_full_file("config.toml", b"port = 9000\nmode = local_a\n")
        .unwrap();
    view_a
        .write_full_file("app.env", b"ENV=local_a\n")
        .unwrap();
    view_a.snapshot("client A conflict edits", false).unwrap();

    view_b
        .write_full_file("config.toml", b"port = 7070\nmode = remote_b\n")
        .unwrap();
    view_b
        .write_full_file("app.env", b"ENV=remote_b\n")
        .unwrap();
    // Out-of-sync online snapshot is blocked by the fail-closed sync gate
    assert!(view_b.snapshot("client B blocked", false).is_err());
    // Simulate concurrent offline commit from Client B published as a sibling tip
    let mgr_b_off = VaultManager::open_with_passphrase(
        tmp.path().join("vault_b"),
        tmp.path().join("cache_b"),
        passphrase,
    )
    .unwrap();
    let view_b_off = mgr_b_off.open_view("main").unwrap();
    let snap_b = view_b_off.snapshot("client B conflict edits", false).unwrap();
    mgr_b_off
        .sync_layer_to_provider(&snap_b.layer_id, provider.as_ref())
        .unwrap();
    mgr_b_off
        .sync_view_head_to_provider("main", provider.as_ref())
        .unwrap();

    // 4. Client A discovers Client B's tip and attempts merge -> conflicts exposed in `.tarfs/merge/`.
    mgr_a.refresh_remote_tips("main").unwrap();
    view_a.merge_sibling_tips().unwrap();

    let conflicts = view_a.conflicts();
    assert_eq!(conflicts.len(), 2, "expected 2 conflicts (config.toml, app.env)");

    let conflicts_json = view_a.read(".tarfs/merge/conflicts.json", 0, 65536).unwrap();
    let conflicts_text = String::from_utf8(conflicts_json).unwrap();
    assert!(conflicts_text.contains("config.toml"));
    assert!(conflicts_text.contains("app.env"));

    assert_eq!(
        view_a.read(".tarfs/merge/base/config.toml", 0, 1024).unwrap(),
        b"port = 8080\nmode = base\n"
    );
    assert_eq!(
        view_a.read(".tarfs/merge/local/config.toml", 0, 1024).unwrap(),
        b"port = 9000\nmode = local_a\n"
    );
    assert_eq!(
        view_a.read(".tarfs/merge/incoming/config.toml", 0, 1024).unwrap(),
        b"port = 7070\nmode = remote_b\n"
    );

    // 5. Resolve config.toml with `Both` -> keeps local and materializes `config.toml.incoming-*`.
    view_a
        .resolve_conflict("config.toml", ConflictResolution::Both)
        .unwrap();
    assert_eq!(
        view_a.read("config.toml", 0, 1024).unwrap(),
        b"port = 9000\nmode = local_a\n"
    );
    let root_entries = view_a.readdir("").unwrap();
    let incoming_copy = root_entries
        .iter()
        .find(|e| e.path.starts_with("config.toml.incoming-"))
        .expect("expected config.toml.incoming-<source> side-by-side copy");
    assert_eq!(
        view_a.read(&incoming_copy.path, 0, 1024).unwrap(),
        b"port = 7070\nmode = remote_b\n"
    );

    // 6. Resolve app.env via `user.tarfs.resolve` xattr (`incoming`).
    view_a
        .setxattr("app.env", "user.tarfs.resolve", b"incoming")
        .unwrap();
    assert_eq!(
        view_a.read("app.env", 0, 1024).unwrap(),
        b"ENV=remote_b\n"
    );
    assert!(
        view_a.conflicts().is_empty(),
        "all conflicts should now be cleared"
    );

    view_a.snapshot("resolved conflicts", false).unwrap();
}

#[test]
fn test_multi_client_mounted_incoming_unlink_and_conflict_strategies() {
    use tarfs_mount::{LocalMountHandle, TarFsMount};

    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote_strat_cloud");
    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir).with_confirmed_durability(true),
    );
    let passphrase = "e2e-strat-secret";

    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("mount_unlink.txt", b"base\n").unwrap();
    view_a.write_full_file("strat_local.txt", b"base\n").unwrap();
    view_a.write_full_file("strat_newer.txt", b"base\n").unwrap();
    view_a.snapshot("base", false).unwrap();

    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let view_b = mgr_b.pull_view_from_provider("main", provider.as_ref()).unwrap();

    // Concurrent edits on 3 files.
    view_a.write_full_file("mount_unlink.txt", b"local_a\n").unwrap();
    view_a.write_full_file("strat_local.txt", b"local_a\n").unwrap();
    view_a.write_full_file("strat_newer.txt", b"local_a\n").unwrap();
    view_a.snapshot("A edits", false).unwrap();

    std::thread::sleep(std::time::Duration::from_millis(1100));
    view_b.write_full_file("mount_unlink.txt", b"incoming_b\n").unwrap();
    view_b.write_full_file("strat_local.txt", b"incoming_b\n").unwrap();
    view_b.write_full_file("strat_newer.txt", b"incoming_b\n").unwrap();
    assert!(view_b.snapshot("B blocked online", false).is_err());
    let mgr_b_off = VaultManager::open_with_passphrase(
        tmp.path().join("vault_b"),
        tmp.path().join("cache_b"),
        passphrase,
    )
    .unwrap();
    let view_b_off = mgr_b_off.open_view("main").unwrap();
    let snap_b = view_b_off.snapshot("B edits (newer)", false).unwrap();
    mgr_b_off
        .sync_layer_to_provider(&snap_b.layer_id, provider.as_ref())
        .unwrap();
    mgr_b_off
        .sync_view_head_to_provider("main", provider.as_ref())
        .unwrap();

    mgr_a.refresh_remote_tips("main").unwrap();
    view_a.merge_sibling_tips().unwrap();
    assert_eq!(view_a.conflicts().len(), 3);

    // 1. Mount view_a and resolve `mount_unlink.txt` by deleting `.tarfs/merge/incoming/mount_unlink.txt`.
    let mount_dir = tmp.path().join("mnt_a");
    let mount_a = LocalMountHandle::mount(view_a.clone(), mount_dir.clone()).unwrap();
    let incoming_file = mount_dir.join(".tarfs/merge/incoming/mount_unlink.txt");
    assert!(incoming_file.exists());
    fs::remove_file(&incoming_file).unwrap();
    mount_a.sync().unwrap();
    assert_eq!(view_a.read("mount_unlink.txt", 0, 64).unwrap(), b"local_a\n");

    // 2. Resolve `strat_local.txt` via ConflictResolution::Local.
    view_a
        .resolve_conflict("strat_local.txt", ConflictResolution::Local)
        .unwrap();
    assert_eq!(view_a.read("strat_local.txt", 0, 64).unwrap(), b"local_a\n");

    // 3. Resolve `strat_newer.txt` via `newer` mtime comparison (B is >= 1s newer -> Incoming).
    let c_newer = view_a
        .conflicts()
        .into_iter()
        .find(|c| c.path == "strat_newer.txt")
        .unwrap();
    let local_mtime = c_newer.local_entry.as_ref().map(|e| e.mtime_sec).unwrap_or(0);
    let inc_mtime = c_newer.incoming_entry.as_ref().map(|e| e.mtime_sec).unwrap_or(0);
    let choice = if inc_mtime >= local_mtime {
        ConflictResolution::Incoming
    } else {
        ConflictResolution::Local
    };
    view_a.resolve_conflict("strat_newer.txt", choice).unwrap();
    assert_eq!(view_a.read("strat_newer.txt", 0, 64).unwrap(), b"incoming_b\n");

    assert!(view_a.conflicts().is_empty());
    Box::new(mount_a).unmount().unwrap();
    view_a.snapshot("all resolved", false).unwrap();
}
