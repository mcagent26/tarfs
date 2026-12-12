//! Cloud-sync simulation tests for TarFS.
//!
//! Simulates out-of-order arrival, duplicate files, partial/temporary sync client copies,
//! and concurrent unique layer/head arrivals in a local cloud-synced directory.
//!
//! Note: This suite is explicitly a local folder simulation of cloud sync client behaviors
//! (e.g. Google Drive, OneDrive, Dropbox sync engines), not validation against live cloud providers.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::sync::Arc;
use tarfs_vfs::{FilesystemRemoteStorageProvider, RemoteStorageProvider, VaultManager};

#[test]
fn test_cloud_sync_simulation_partial_files_and_duplicate_arrivals() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("cloud_sync_folder");

    // Initialize vault with remote sync folder
    let provider = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "passphrase123", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    mgr.sync_view_head_to_provider("main", provider.as_ref())
        .unwrap();

    let view = mgr.open_view("main").unwrap();
    view.write("doc.txt", 0, b"Initial durable document")
        .unwrap();
    let report = view.snapshot("Snapshot 1", false).unwrap();
    let head_id_1 = report.layer_id.clone();

    // 1. Simulate Cloud Sync creating partial/temporary files (e.g. .tmp, .crdownload, .part)
    let heads_remote_dir = remote_dir.join("heads").join("main");
    fs::write(
        heads_remote_dir.join("partial_upload.head.tmp"),
        b"incomplete buffer data",
    )
    .unwrap();
    fs::write(
        heads_remote_dir.join(".syncthing.head.tmp"),
        b"sync metadata",
    )
    .unwrap();

    // Provider discovery should ignore temporary files and still find head_id_1
    let head_file = provider
        .get_view_head_by_id("main", &head_id_1)
        .unwrap();
    assert!(head_file.is_some(), "Head must be found despite partial sync files");

    // 2. Simulate Duplicate arrivals (cloud sync client re-uploading or duplicating head)
    let original_bytes = fs::read(heads_remote_dir.join(format!("{head_id_1}.head"))).unwrap();
    fs::write(
        heads_remote_dir.join(format!("{head_id_1}_duplicate.head")),
        &original_bytes,
    )
    .unwrap();

    // Repeated query should succeed idempotently
    let head_recheck = provider
        .get_view_head_by_id("main", &head_id_1)
        .unwrap();
    assert!(head_recheck.is_some(), "Head must remain valid after duplicate arrival");
}

#[test]
fn test_cloud_sync_simulation_concurrent_unique_sibling_head_arrivals() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir_1 = tmp.path().join("vault_client_1");
    let cache_dir_1 = tmp.path().join("cache_client_1");
    let vault_dir_2 = tmp.path().join("vault_client_2");
    let cache_dir_2 = tmp.path().join("cache_client_2");
    let remote_dir = tmp.path().join("cloud_sync_folder");

    let provider = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));

    // Client 1 initializes vault
    let mgr1 = VaultManager::init_vault(
        vault_dir_1.clone(),
        cache_dir_1,
        "passphrase123",
        None,
    )
    .unwrap();
    mgr1.set_remote_provider(provider.clone());

    let view1 = mgr1.open_view("main").unwrap();
    view1.write("base.txt", 0, b"base data").unwrap();
    view1.snapshot("Base commit", false).unwrap();

    // Client 2 initializes its local vault replica from same master passphrase
    // Copy tarfs.vault header, base layers, and head so client 2 starts from base commit
    std::fs::create_dir_all(&vault_dir_2).unwrap();
    std::fs::copy(
        vault_dir_1.join("tarfs.vault"),
        vault_dir_2.join("tarfs.vault"),
    )
    .unwrap();
    std::fs::create_dir_all(vault_dir_2.join("heads")).unwrap();
    std::fs::copy(
        vault_dir_1.join("heads").join("main.head.enc"),
        vault_dir_2.join("heads").join("main.head.enc"),
    )
    .unwrap();
    let layers_dst = vault_dir_2.join("layers");
    std::fs::create_dir_all(&layers_dst).unwrap();
    for entry in std::fs::read_dir(vault_dir_1.join("layers")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), layers_dst.join(entry.file_name())).unwrap();
    }

    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
        if !src.exists() {
            return;
        }
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = dst.join(entry.file_name());
            if path.is_dir() {
                copy_dir_recursive(&path, &target);
            } else if !target.exists() {
                std::fs::copy(&path, &target).unwrap();
            }
        }
    }

    let cloud_dir_2 = tmp.path().join("cloud_sync_folder_2");
    copy_dir_recursive(&remote_dir, &cloud_dir_2);
    let provider_2 = Arc::new(tarfs_vfs::FilesystemRemoteStorageProvider::new(cloud_dir_2.clone()));

    let mgr2 = VaultManager::open_with_passphrase(
        vault_dir_2.clone(),
        cache_dir_2,
        "passphrase123",
    )
    .unwrap();
    mgr2.set_remote_provider(provider_2);

    // Client 1 writes change A and snapshots to cloud (auto-publishes head to cloud folder)
    let view1 = mgr1.open_view("main").unwrap();
    view1.write("client1.txt", 0, b"client 1 data").unwrap();
    view1.snapshot("Client 1 commit", false).unwrap();

    // Client 2 writes change B and snapshots concurrently before seeing Client 1's head
    let view2 = mgr2.open_view("main").unwrap();
    view2.write("client2.txt", 0, b"client 2 data").unwrap();
    view2.snapshot("Client 2 commit", false).unwrap();

    // Simulate cloud sync delivering Client 2's new layer & head files to remote_dir and Client 1's local vault
    copy_dir_recursive(&cloud_dir_2, &remote_dir);
    for entry in std::fs::read_dir(vault_dir_2.join("layers")).unwrap() {
        let entry = entry.unwrap();
        let target = vault_dir_1.join("layers").join(entry.file_name());
        if !target.exists() {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }

    // Client 1 now discovers Client 2's sibling tip that arrived in cloud sync folder
    let tips = mgr1.discover_remote_view_tips("main", provider.as_ref()).unwrap();
    assert!(
        tips.len() >= 2,
        "Cloud sync simulation must detect multiple concurrent tips"
    );

    let current_head = view1.head_layer_id();
    let sibling_head_ids: Vec<String> = tips
        .into_iter()
        .map(|(id, _)| id)
        .filter(|id| Some(id) != current_head.as_ref())
        .collect();
    assert!(!sibling_head_ids.is_empty());
    view1.set_sibling_tips(sibling_head_ids);

    // Client 1 discovers and merges remote sibling tips
    let merge_reports = view1.merge_sibling_tips().unwrap();
    assert!(
        !merge_reports.is_empty(),
        "Must merge discovered sibling tips from cloud folder"
    );

    // Snapshot merge result
    view1.snapshot("Merge sibling tips", false).unwrap();

    // Verify both files exist in client 1 view
    let doc1 = view1.read("client1.txt", 0, 100).unwrap();
    assert_eq!(doc1, b"client 1 data");
    let doc2 = view1.read("client2.txt", 0, 100).unwrap();
    assert_eq!(doc2, b"client 2 data");
}
