//! Deep generational snapshot chains (55+ generations) with alternating clients,
//! criss-cross merges, and lagging client catch-up E2E test (`multi_deep_chains`).

use std::fs;
use std::sync::Arc;
use tarfs_mount::{LocalMountHandle, TarFsMount};
use tarfs_vfs::{FilesystemRemoteStorageProvider, VaultManager};

#[test]
fn test_multi_client_deep_60_generation_chain_and_lagging_catchup() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote_deep_chain");
    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir).with_confirmed_durability(true),
    );
    let passphrase = "e2e-deep-chain-secret";

    // 1. Client A creates generation 1 with an anchor file.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a
        .write_full_file("gen01/anchor.txt", b"gen-01-anchor-data")
        .unwrap();
    view_a.snapshot("gen 1", false).unwrap();

    // 2. Pair Client B and lagging Client C at generation 1.
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let view_b = mgr_b.pull_view_from_provider("main", provider.as_ref()).unwrap();

    let vault_c = tmp.path().join("vault_c");
    let cache_c = tmp.path().join("cache_c");
    fs::create_dir_all(&vault_c).unwrap();
    fs::create_dir_all(&cache_c).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_c.join("tarfs.vault")).unwrap();
    let mgr_c = VaultManager::open_with_passphrase(vault_c, cache_c, passphrase).unwrap();
    mgr_c.set_remote_provider(provider.clone());
    let view_c = mgr_c.pull_view_from_provider("main", provider.as_ref()).unwrap();

    // 3. Evolve 55+ generations across 5 epochs of concurrent client work + criss-cross merges.
    let mut gen = 1usize;
    for epoch in 0..5 {
        // Client A catches up with any remote tip before committing 6 sequential generations.
        for tip in mgr_a.refresh_remote_tips("main").unwrap() {
            view_a.merge_from_head(&tip, None).unwrap();
            assert!(view_a.conflicts().is_empty());
            view_a.snapshot(&format!("catchup epoch {epoch} A"), false).unwrap();
        }
        // Client A commits 6 sequential generations.
        for _ in 0..6 {
            gen += 1;
            let path = if gen == 35 {
                "gen35/mid.txt".to_string()
            } else {
                format!("history/a_{gen:03}.txt")
            };
            view_a
                .write_full_file(&path, format!("payload-gen-{gen}").as_bytes())
                .unwrap();
            view_a.snapshot(&format!("gen {gen}"), false).unwrap();
        }

        // Client B catches up with A's remote tip, then commits 5 sequential generations.
        for tip in mgr_b.refresh_remote_tips("main").unwrap() {
            view_b.merge_from_head(&tip, None).unwrap();
            assert!(view_b.conflicts().is_empty());
            view_b.snapshot(&format!("catchup epoch {epoch} B"), false).unwrap();
        }
        for _ in 0..5 {
            gen += 1;
            let path = if gen == 35 {
                "gen35/mid.txt".to_string()
            } else {
                format!("history/b_{gen:03}.txt")
            };
            view_b
                .write_full_file(&path, format!("payload-gen-{gen}").as_bytes())
                .unwrap();
            view_b.snapshot(&format!("gen {gen}"), false).unwrap();
        }

        // Periodic criss-cross merge between A and B.
        for tip in mgr_a.refresh_remote_tips("main").unwrap() {
            view_a.merge_from_head(&tip, None).unwrap();
            assert!(view_a.conflicts().is_empty());
            view_a.snapshot(&format!("merge epoch {epoch} A"), false).unwrap();
        }
        for tip in mgr_b.refresh_remote_tips("main").unwrap() {
            view_b.merge_from_head(&tip, None).unwrap();
            assert!(view_b.conflicts().is_empty());
            view_b.snapshot(&format!("merge epoch {epoch} B"), false).unwrap();
        }
    }

    // Final tip commit on Client A (gen 56+) after catching up with Client B's last merge.
    for tip in mgr_a.refresh_remote_tips("main").unwrap() {
        view_a.merge_from_head(&tip, None).unwrap();
        assert!(view_a.conflicts().is_empty());
        view_a.snapshot("final catchup A", false).unwrap();
    }
    view_a
        .write_full_file("gen56/tip.txt", b"payload-gen-56-tip")
        .unwrap();
    view_a.snapshot("final tip", false).unwrap();

    assert_eq!(
        view_a.read("gen01/anchor.txt", 0, 64).unwrap(),
        b"gen-01-anchor-data"
    );
    assert_eq!(
        view_a.read("gen35/mid.txt", 0, 64).unwrap(),
        b"payload-gen-35"
    );
    assert_eq!(
        view_a.read("gen56/tip.txt", 0, 64).unwrap(),
        b"payload-gen-56-tip"
    );

    // 4. Mount Client A's 55+ layer view and verify handle open/read/close works cleanly.
    let mount_a = LocalMountHandle::mount(view_a.clone(), tmp.path().join("mnt_a")).unwrap();
    let hid = mount_a.open_handle("gen01/anchor.txt").unwrap();
    let bytes = mount_a.read_handle(hid, 0, 32).unwrap();
    assert_eq!(bytes, b"gen-01-anchor-data");
    mount_a.close_handle(hid).unwrap();
    Box::new(mount_a).unmount().unwrap();

    // 5. Lagging Client C (still at generation 1) catches up to the latest tip cleanly.
    for tip in mgr_c.refresh_remote_tips("main").unwrap() {
        view_c.merge_from_head(&tip, None).unwrap();
        assert!(view_c.conflicts().is_empty());
        view_c.snapshot("catchup C", false).unwrap();
    }
    assert_eq!(
        view_c.read("gen01/anchor.txt", 0, 64).unwrap(),
        b"gen-01-anchor-data"
    );
    assert_eq!(
        view_c.read("gen35/mid.txt", 0, 64).unwrap(),
        b"payload-gen-35"
    );
    assert_eq!(
        view_c.read("gen56/tip.txt", 0, 64).unwrap(),
        b"payload-gen-56-tip"
    );
}
