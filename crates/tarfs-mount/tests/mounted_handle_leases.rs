//! Integration test for `LocalMountHandle` open file handle leases pinning backing layer cache.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::sync::Arc;
use tarfs_mount::LocalMountHandle;
use tarfs_vfs::{RemoteStorageProvider, VaultManager};

#[test]
fn test_mount_open_file_handle_pins_layer_cache_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mount");

    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "mount_secret",
        None,
    )
    .unwrap();
    let view = mgr.open_view("main").unwrap();

    // 1. Create a file and commit snapshot
    view.write_full_file("mounted_file.txt", b"Mounted layer content")
        .unwrap();
    let snap = view.snapshot("Snap 1", false).unwrap();
    let layer_id = snap.layer_id;

    // 2. Mount view to mount directory
    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();

    // Verify file is projected to disk
    let projected = fs::read(mount_dir.join("mounted_file.txt")).unwrap();
    assert_eq!(projected, b"Mounted layer content");

    let cache = mgr.layer_cache().expect("cache must be present");
    assert!(cache.layer_tar_path(&layer_id).exists());

    // 3. Open a file handle through LocalMountHandle (e.g. standard file descriptor opened by Finder/app)
    let hid = mount.open_file_handle("mounted_file.txt").unwrap();
    assert!(mount.has_open_lease_for_layer(&layer_id));
    assert!(cache.has_open_handles(&layer_id));

    // 4. Reading through the open handle succeeds and is bound to the opened entry
    let read_bytes = mount.read_file_handle(hid, 0, 100).unwrap();
    assert_eq!(read_bytes, b"Mounted layer content");

    // Invalid handle ID returns EBADF
    assert!(mount.read_file_handle(9999, 0, 100).is_err());
    assert!(mount.close_file_handle(9999).is_err());

    // 5. Replace or modify the path in the view with different content
    view.write_full_file("mounted_file.txt", b"NEW REPLACED CONTENT IN UPPER").unwrap();

    // Reading through the open handle still reads the original pinned lower-layer entry
    let pinned_bytes = mount.read_file_handle(hid, 0, 100).unwrap();
    assert_eq!(pinned_bytes, b"Mounted layer content", "handle must stay bound to opened entry");

    cache.mark_remotely_durable(&layer_id).unwrap();

    // 6. Attempting to evict the layer while the mounted file handle is open MUST fail
    let evict_err = cache.evict_layer(&layer_id, true).unwrap_err();
    assert!(
        evict_err.to_string().contains("active open file handles"),
        "eviction must fail while mount handle is open"
    );
    assert!(cache.layer_tar_path(&layer_id).exists());

    // 7. Close the mounted file handle
    mount.close_file_handle(hid).unwrap();
    assert!(!mount.has_open_lease_for_layer(&layer_id));
    assert!(!cache.has_open_handles(&layer_id));

    // 8. Eviction now succeeds cleanly
    cache.evict_layer(&layer_id, true).unwrap();
    assert!(!cache.layer_tar_path(&layer_id).exists());
}

#[test]
fn test_writable_mount_precondition_requires_provider_registration() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mount");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir, "secret", None).unwrap();
    let view_no_provider = mgr.open_view("main").unwrap();

    // 0. Writable mount without a provider MUST fail closed
    let no_prov_res = LocalMountHandle::mount(view_no_provider.clone(), mount_dir.clone());
    assert!(no_prov_res.is_err());
    assert!(no_prov_res.err().unwrap().to_string().contains("remote storage provider is required"));

    let mock = std::sync::Arc::new(tarfs_vfs::MockRemoteStorageProvider::new("mock-precond"));
    mgr.set_remote_provider(mock.clone());

    let view = mgr.open_view("main").unwrap();

    // 1. Writable mount successfully registers lease on provider
    let mount = LocalMountHandle::mount(view.clone(), mount_dir.clone()).unwrap();
    assert!(mount.mount_record.is_some());
    let active_mounts = mock.list_mounts("main", false).unwrap();
    assert_eq!(active_mounts.len(), 1);
    assert_eq!(active_mounts[0].mount_id, mount.mount_record.as_ref().unwrap().mount_id);

    // 2. Clean unmount removes the lease
    mount.unmount().unwrap();
    assert_eq!(mock.list_mounts("main", false).unwrap().len(), 0);

    // 3. Drop unmount: dropping the handle without calling unmount explicitly also cleans up
    let mount2 = LocalMountHandle::mount(view.clone(), mount_dir.clone()).unwrap();
    assert_eq!(mock.list_mounts("main", false).unwrap().len(), 1);
    drop(mount2);
    assert_eq!(mock.list_mounts("main", false).unwrap().len(), 0);

    // 4. Provider failure: when provider registration fails, writable mount creation FAILS CLOSED
    mock.set_fail_uploads(true);
    let mount_res = LocalMountHandle::mount(view.clone(), mount_dir.clone());
    assert!(mount_res.is_err());
    let mount_err = mount_res.err().unwrap();
    assert!(
        mount_err.to_string().contains("Failed to register writable mount"),
        "writable mount must fail when provider registration fails"
    );
    mock.set_fail_uploads(false);

    // 5. Read-only mount: does not register with provider and succeeds even when provider is failing
    mock.set_fail_uploads(true);
    let ro_mount = LocalMountHandle::mount_with_options(view.clone(), mount_dir.clone(), true, None, None).unwrap();
    assert!(ro_mount.mount_record.is_none());
    assert_eq!(mock.list_mounts("main", false).unwrap().len(), 0);
    mock.set_fail_uploads(false);

    // 6. Mount-side defense: if base_head has already been trimmed on provider, mount rolls back registration and fails
    view.write_full_file("doc.txt", b"v1").unwrap();
    let snap1 = view.snapshot("Snap 1", false).unwrap();
    view.write_full_file("doc.txt", b"v2").unwrap();
    let _snap2 = view.snapshot("Snap 2", false).unwrap();

    // Simulate that snap1 is missing on the remote provider
    assert!(mock.remove_head_for_test("main", &snap1.layer_id));

    // Reconstruct a stale local view still referencing snap1 as base head
    let stale_head = tarfs_tar::ViewHead {
        view_name: "stale_view".to_string(),
        head_layer_id: Some(snap1.layer_id.clone()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-10T08:00:00Z".to_string(),
    };
    stale_head.save(&vault_dir, mgr.master_key()).unwrap();
    let stale_view = mgr.open_view("stale_view").unwrap();

    let mount_trimmed_res = LocalMountHandle::mount(stale_view, mount_dir.clone());
    assert!(mount_trimmed_res.is_err());
    assert!(mount_trimmed_res.err().unwrap().to_string().contains("no longer exists on remote provider"));
    assert_eq!(mock.list_mounts("stale_view", false).unwrap().len(), 0, "aborted mount must roll back registration");
}

#[test]
fn test_mount_registration_rollback_on_failed_lease_removal_s4_13() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mount");

    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "mount_secret",
        None,
    )
    .unwrap();
    let mock = Arc::new(tarfs_vfs::MockRemoteStorageProvider::new("mock"));
    mgr.set_remote_provider(mock.clone());
    let view = mgr.open_view("main").unwrap();

    view.write_full_file("doc.txt", b"content").unwrap();
    let snap = view.snapshot("Snap", false).unwrap();

    // Reconstruct stale view with trimmed head
    assert!(mock.remove_head_for_test("main", &snap.layer_id));
    let stale_head = tarfs_tar::ViewHead {
        view_name: "stale_view2".to_string(),
        head_layer_id: Some(snap.layer_id.clone()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-10T08:00:00Z".to_string(),
    };
    stale_head.save(&vault_dir, mgr.master_key()).unwrap();
    let stale_view = mgr.open_view("stale_view2").unwrap();

    // Invalidate provider cleanup so remove_mount fails during rollback
    mock.set_fail_cleanup(true);

    let err = LocalMountHandle::mount(stale_view.clone(), mount_dir.clone()).unwrap_err();
    let err_msg = format!("{err:#}");
    // Verify BOTH original error and rollback error are present
    assert!(
        err_msg.contains("no longer exists on remote provider") || err_msg.contains("Failed to verify base head"),
        "must report original failure: {err_msg}"
    );
    assert!(
        err_msg.contains("remote lease rollback failed") || err_msg.contains("Failed to remove mount lease"),
        "must report rollback failure: {err_msg}"
    );

    // 1. Verify remote lease remained registered because transient cleanup failed
    let active_mounts = mock.list_mounts("stale_view2", false).unwrap();
    assert_eq!(active_mounts.len(), 1, "mount registration remains on provider after failed rollback");
    let failed_mid = active_mounts[0].mount_id.clone();

    // 2. Verify durable cleanup record was written to the view cache
    let pending_file = stale_view.cache_dir.join("pending_mount_cleanups.json");
    assert!(pending_file.exists(), "durable pending cleanup record must be persisted");
    let pending_items = tarfs_mount::local_mount::load_pending_mount_cleanups(&stale_view.cache_dir).unwrap();
    assert_eq!(pending_items.len(), 1);
    assert_eq!(pending_items[0].mount_id, failed_mid);

    // 3. Clear transient provider failure and retry cleanup
    mock.set_fail_cleanup(false);

    let cleaned = LocalMountHandle::retry_pending_mount_cleanups(&stale_view).unwrap();
    assert_eq!(cleaned, 1, "retry must process and remove the pending lease");

    // 4. Verify the registration is now completely removed from remote provider
    let remaining_mounts = mock.list_mounts("stale_view2", false).unwrap();
    assert_eq!(remaining_mounts.len(), 0, "registration must be eventually removed after transient failure clears");

    // 5. Verify the durable pending record is cleaned up
    let post_pending = tarfs_mount::local_mount::load_pending_mount_cleanups(&stale_view.cache_dir).unwrap();
    assert_eq!(post_pending.len(), 0, "pending cleanup file must be cleared after successful retry");

    // 6. Direct retryable guard test: MountRegistrationGuard retains ownership on failure
    mock.set_fail_cleanup(true);
    let mut guard = tarfs_mount::local_mount::MountRegistrationGuard::new(
        mock.clone(),
        "main".to_string(),
        "direct_retry_test".to_string(),
        view.cache_dir.clone(),
    );
    assert!(guard.is_active());
    let roll_err = guard.rollback().unwrap_err();
    assert!(roll_err.to_string().contains("Failed to remove mount lease"));
    assert!(guard.is_active(), "guard must retain active ownership when rollback fails");

    mock.set_fail_cleanup(false);
    guard.rollback().unwrap();
    assert!(!guard.is_active(), "guard must become inactive after successful rollback");
}
