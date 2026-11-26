//! Desktop cloud sync eventual consistency, out-of-order arrival, transient `.tmp` tolerance,
//! and collision-free UUID head naming E2E tests (`desktop_sync_sim`).

use std::fs;
use std::sync::Arc;
use tarfs_vfs::{FilesystemRemoteStorageProvider, VaultManager};

#[test]
fn test_desktop_sync_out_of_order_arrival_tmp_files_and_upload_locks() {
    let tmp = tempfile::tempdir().unwrap();
    let sync_a = tmp.path().join("sync_folder_a");
    let sync_b = tmp.path().join("sync_folder_b");
    fs::create_dir_all(&sync_a).unwrap();
    fs::create_dir_all(&sync_b).unwrap();

    let provider_a = Arc::new(
        FilesystemRemoteStorageProvider::new(sync_a.clone()).with_confirmed_durability(true),
    );
    let provider_b = Arc::new(
        FilesystemRemoteStorageProvider::new(sync_b.clone()).with_confirmed_durability(true),
    );
    let passphrase = "e2e-desktop-sync-secret";

    // 1. Client A initializes vault and commits base snapshot 1.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider_a.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("base.txt", b"base-v1\n").unwrap();
    let snap1 = view_a.snapshot("base snapshot", false).unwrap();

    // Replicate snapshot 1 completely to sync_b.
    copy_dir_recursive(&sync_a, &sync_b);

    // 2. Client B pairs from sync_b.
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
    mgr_b.set_remote_provider(provider_b.clone());
    let view_b = mgr_b
        .pull_view_from_provider("main", provider_b.as_ref())
        .unwrap();
    assert_eq!(view_b.read("base.txt", 0, 32).unwrap(), b"base-v1\n");

    // 3. Client A commits snapshot 2.
    view_a
        .write_full_file("docs/synced.txt", b"out-of-order-payload\n")
        .unwrap();
    let snap2 = view_a.snapshot("snapshot 2", false).unwrap();
    let id2 = snap2.layer_id.clone();

    // 4. Inject transient desktop sync client temp files into sync_b before/during sync.
    fs::write(sync_b.join("heads/main/.gdrive-temp"), b"partial-head").unwrap();
    fs::write(
        sync_b.join("heads/main/20261115_deadbeef.head.crdownload"),
        b"downloading",
    )
    .unwrap();
    fs::write(
        sync_b.join("heads/main/~syncthing~main.head.tmp"),
        b"syncthing-tmp",
    )
    .unwrap();
    fs::create_dir_all(sync_b.join(".dropbox.cache")).unwrap();
    fs::write(sync_b.join("layers/partial.tar.tmp"), b"partial-tar").unwrap();

    // 5. Out-of-order arrival: replicate ONLY `heads/main/<id2>.head` to sync_b before its `.tar`/`.idx.enc`.
    let head_src = sync_a.join("heads/main").join(format!("{id2}.head"));
    let head_dst = sync_b.join("heads/main").join(format!("{id2}.head"));
    fs::copy(&head_src, &head_dst).unwrap();

    // Client B refreshes remote tips (ignoring .tmp/.crdownload/.gdrive-temp), sees pending layer is missing,
    // and fails closed gracefully without panicking or corrupting base.txt.
    let refresh_or_merge = mgr_b
        .refresh_remote_tips("main")
        .and_then(|_| view_b.merge_from_head(&id2, None).map(|_| ()));
    assert!(
        refresh_or_merge.is_err(),
        "must fail closed when head arrives before its .tar/.idx.enc layer"
    );
    assert_eq!(view_b.read("base.txt", 0, 32).unwrap(), b"base-v1\n");

    // 6. Now replicate `.idx.enc` and `.tar` for snap2, AND hold a shared read handle on `.tar`
    //    to simulate a desktop sync client uploading the layer while Client B reads it.
    let idx_src = sync_a.join("layers").join(format!("{id2}.idx.enc"));
    let idx_dst = sync_b.join("layers").join(format!("{id2}.idx.enc"));
    let tar_src = sync_a.join("layers").join(format!("{id2}.tar"));
    let tar_dst = sync_b.join("layers").join(format!("{id2}.tar"));
    fs::copy(&idx_src, &idx_dst).unwrap();
    fs::copy(&tar_src, &tar_dst).unwrap();

    let _upload_read_lock = fs::File::open(&tar_dst).unwrap();

    // Client B refreshes and merges cleanly while the sync agent holds a shared read handle.
    let tips_b = mgr_b.refresh_remote_tips("main").unwrap();
    assert!(tips_b.contains(&id2));
    view_b.merge_from_head(&id2, None).unwrap();
    view_b.snapshot("converged snap2", false).unwrap();
    assert_eq!(
        view_b.read("docs/synced.txt", 0, 64).unwrap(),
        b"out-of-order-payload\n"
    );

    // 7. Verify absence of "conflicted copy" files when two clients write concurrently to the same folder.
    let shared_provider = Arc::new(
        FilesystemRemoteStorageProvider::new(sync_a.clone()).with_confirmed_durability(true),
    );
    mgr_a.set_remote_provider(shared_provider.clone());
    mgr_b.set_remote_provider(shared_provider.clone());

    view_a.write_full_file("concurrent_a.txt", b"A").unwrap();
    let snap_a = view_a.snapshot("concurrent A", false).unwrap();
    view_b.write_full_file("concurrent_b.txt", b"B").unwrap();
    // Out-of-sync online snapshot is blocked by the fail-closed sync gate; simulate concurrent offline commit
    assert!(view_b.snapshot("blocked out of sync B", false).is_err());
    let mgr_b_off = VaultManager::open_with_passphrase(
        mgr_b.vault_dir.clone(),
        mgr_b.cache_root.clone(),
        passphrase,
    )
    .unwrap();
    let view_b_off = mgr_b_off.open_view("main").unwrap();
    let snap_b = view_b_off.snapshot("concurrent B", false).unwrap();
    mgr_b_off
        .sync_layer_to_provider(&snap_b.layer_id, shared_provider.as_ref())
        .unwrap();
    mgr_b_off
        .sync_view_head_to_provider("main", shared_provider.as_ref())
        .unwrap();

    assert_ne!(snap_a.layer_id, snap_b.layer_id);
    assert_ne!(snap1.layer_id, snap_a.layer_id);
    for entry in fs::read_dir(sync_a.join("heads/main")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.to_lowercase().contains("conflicted"),
            "unexpected conflicted copy head: {name}"
        );
    }
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else if ty.is_file() {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}
