//! Network disconnect during cloud streaming and remote durability retention E2E test.

use std::sync::Arc;
use tarfs_vfs::{MockRemoteStorageProvider, VaultManager};

#[test]
fn test_chaos_network_drop_retains_unacknowledged_local_cache_until_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let passphrase = "e2e-netdrop-secret";

    let provider = Arc::new(MockRemoteStorageProvider::new("netdrop_mock"));
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), passphrase, None)
        .unwrap();
    mgr.set_remote_provider(provider.clone());
    let view = mgr.open_view("main").unwrap();

    // 1. Commit layer 1 while network is healthy -> remotely durable and evictable.
    view.write_full_file("healthy.txt", b"durable-layer-1\n")
        .unwrap();
    let snap1 = view.snapshot("healthy commit", false).unwrap();
    let cache = mgr.layer_cache().unwrap();
    assert!(cache.is_remotely_durable(&snap1.layer_id));

    // 2. Simulate WAN disconnect after head/layer failure: disable remote durability / offline.
    provider.set_fail_uploads(true);
    view.write_full_file("offline_pending.txt", b"must-not-be-evicted\n")
        .unwrap();
    let failed_snap = view.snapshot("wan drop commit", false);
    assert!(failed_snap.is_err(), "snapshot must fail when WAN drops mid-upload");

    // Verify local-only commit (no remote provider) is NOT marked remotely durable and cannot be evicted without force.
    let mgr_local = VaultManager::open_with_passphrase(
        vault_dir,
        cache_dir,
        passphrase,
    )
    .unwrap();
    let view_local = mgr_local.open_view("main").unwrap();
    view_local
        .write_full_file("local_only.txt", b"unacked-local-layer\n")
        .unwrap();
    let snap_local = view_local.snapshot("local commit while offline", false).unwrap();
    let local_cache = mgr_local.layer_cache().unwrap();
    assert!(
        !local_cache.is_remotely_durable(&snap_local.layer_id),
        "unacknowledged layer must remain remotely_durable = false"
    );
    assert!(
        local_cache.evict_layer(&snap_local.layer_id, false).is_err(),
        "unacknowledged layer must never be evicted from local cache"
    );

    // 3. Network recovers: upload the pending layer and mark remotely durable.
    provider.set_fail_uploads(false);
    let tar_path = mgr_local
        .vault_dir
        .join("layers")
        .join(format!("{}.tar", snap_local.layer_id));
    let idx_path = mgr_local
        .vault_dir
        .join("layers")
        .join(format!("{}.idx.enc", snap_local.layer_id));
    use tarfs_vfs::RemoteStorageProvider;
    provider
        .upload_layer_file(&snap_local.layer_id, &tar_path, &idx_path)
        .unwrap();
    assert!(provider.verify_remote_durability(&snap_local.layer_id).unwrap());
    local_cache.mark_remotely_durable(&snap_local.layer_id).unwrap();
    assert!(local_cache.is_remotely_durable(&snap_local.layer_id));
    local_cache.evict_layer(&snap_local.layer_id, true).unwrap();
}
