//! Three-client non-conflicting distributed sync and automatic 3-way merge E2E test (`multi_sync`).

use std::fs;
use std::sync::Arc;
use tarfs_vfs::{FilesystemRemoteStorageProvider, VaultManager};

#[test]
fn test_multi_client_three_way_non_conflicting_sync_convergence() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote_cloud");
    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone()).with_confirmed_durability(true),
    );
    let passphrase = "e2e-three-client-secret";

    // 1. Client A initializes the vault and commits a shared base snapshot.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());

    let view_a = mgr_a.open_view("main").unwrap();
    view_a
        .write_full_file("README.md", b"# Shared Workspace\n")
        .unwrap();
    view_a.snapshot("base commit", false).unwrap();

    // 2. Clients B and C pair from the shared vault header and pull the base state.
    let mut clients = Vec::new();
    for label in ["b", "c"] {
        let vdir = tmp.path().join(format!("vault_{label}"));
        let cdir = tmp.path().join(format!("cache_{label}"));
        fs::create_dir_all(&vdir).unwrap();
        fs::create_dir_all(&cdir).unwrap();
        fs::copy(vault_a.join("tarfs.vault"), vdir.join("tarfs.vault")).unwrap();

        let mgr = VaultManager::open_with_passphrase(vdir, cdir, passphrase).unwrap();
        mgr.set_remote_provider(provider.clone());
        let view = mgr.pull_view_from_provider("main", provider.as_ref()).unwrap();
        clients.push((mgr, view));
    }
    let (mgr_b, view_b) = clients.remove(0);
    let (mgr_c, view_c) = clients.remove(0);

    // 3. Client A commits online; Client B commits concurrently while offline, then publishes its sibling head.
    view_a
        .write_full_file("docs/a.txt", b"written by client A\n")
        .unwrap();
    view_a.snapshot("client A edit", false).unwrap();

    // Verify fail-closed sync gate blocks out-of-sync online snapshot on Client B
    view_b
        .write_full_file("src/b.rs", b"pub fn from_b() -> u32 { 2 }\n")
        .unwrap();
    assert!(view_b.snapshot("client B blocked online", false).is_err());

    // Simulate Client B having committed concurrently while offline and pushing a sibling tip
    let mgr_b_offline = VaultManager::open_with_passphrase(
        mgr_b.vault_dir.clone(),
        mgr_b.cache_root.clone(),
        passphrase,
    )
    .unwrap();
    let view_b_off = mgr_b_offline.open_view("main").unwrap();
    let snap_b = view_b_off.snapshot("client B edit", false).unwrap();
    mgr_b_offline
        .sync_layer_to_provider(&snap_b.layer_id, provider.as_ref())
        .unwrap();
    mgr_b_offline
        .sync_view_head_to_provider("main", provider.as_ref())
        .unwrap();

    // 4. Client C discovers sibling tips (H_A, H_B) and merges them cleanly.
    let tips = mgr_c.refresh_remote_tips("main").unwrap();
    assert!(
        tips.len() >= 2,
        "expected at least 2 unmerged remote tips on Client C, got {}",
        tips.len()
    );
    for tip in tips {
        view_c.merge_from_head(&tip, None).unwrap();
        assert!(
            view_c.conflicts().is_empty(),
            "disjoint edits must converge with zero conflicts"
        );
        view_c.snapshot("converge remote tip", false).unwrap();
    }

    assert_eq!(
        view_c.read("README.md", 0, 64).unwrap(),
        b"# Shared Workspace\n"
    );
    assert_eq!(
        view_c.read("docs/a.txt", 0, 64).unwrap(),
        b"written by client A\n"
    );
    assert_eq!(
        view_c.read("src/b.rs", 0, 64).unwrap(),
        b"pub fn from_b() -> u32 { 2 }\n"
    );

    // 5. Client A pulls/merges converged state and sees Client B's file too.
    mgr_a.refresh_remote_tips("main").unwrap();
    view_a.merge_sibling_tips().unwrap();
    assert!(view_a.conflicts().is_empty());
    assert_eq!(
        view_a.read("src/b.rs", 0, 64).unwrap(),
        b"pub fn from_b() -> u32 { 2 }\n"
    );
    drop(mgr_b);
}
