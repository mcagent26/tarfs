//! Live Google Drive integration test.
//!
//! Marked `#[ignore]` to ensure sandboxed and CI test suites run cleanly offline.
//! Run interactively with live Google Drive credentials:
//! ```bash
//! TARFS_GDRIVE_ACCESS_TOKEN="ya29..." \
//! cargo test -p tarfs-cloud --test google_drive_live -- --ignored --nocapture
//! ```
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use tarfs_cloud::*;
use tarfs_mount::{LocalMountHandle, MountMode, TarFsMount};
use tarfs_tar::LayerRangeReader;
use tarfs_vfs::{MountRecord, RemoteStorageProvider, SubsumptionProof, VaultManager};

fn get_live_auth_manager() -> Option<OAuthTokenManager> {
    let direct_access_token = std::env::var("TARFS_GDRIVE_ACCESS_TOKEN").ok();
    let client_id = std::env::var("TARFS_GDRIVE_CLIENT_ID").ok();
    let client_secret = std::env::var("TARFS_GDRIVE_CLIENT_SECRET").unwrap_or_default();
    let refresh_token = std::env::var("TARFS_GDRIVE_REFRESH_TOKEN").unwrap_or_default();

    if let Some(access_tok) = direct_access_token.filter(|t| !t.trim().is_empty()) {
        println!("Using direct TARFS_GDRIVE_ACCESS_TOKEN.");
        return Some(OAuthTokenManager::with_static_token(&access_tok));
    }
    if let Some(cid) = client_id.filter(|id| !id.trim().is_empty()) {
        println!("Using OAuthTokenManager with refresh token from env.");
        let bridge = AsyncBridge::default();
        return Some(OAuthTokenManager::new(
            "https://oauth2.googleapis.com/token",
            &cid,
            &client_secret,
            &refresh_token,
            bridge,
        ));
    }

    // Check local credential files if present in the workspace
    let search_dirs = [
        std::path::PathBuf::from("."),
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."),
    ];

    let mut client_id_opt = None;
    let mut client_secret_opt = None;
    let mut refresh_token_opt = None;

    for dir in &search_dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("client_secret") && name.ends_with(".json") {
                    if let Ok(secret_str) = std::fs::read_to_string(entry.path()) {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&secret_str) {
                            if let Some(web) = val.get("web").or_else(|| val.get("installed")) {
                                client_id_opt = web.get("client_id").and_then(|v| v.as_str()).map(|s| s.to_string());
                                client_secret_opt = web.get("client_secret").and_then(|v| v.as_str()).map(|s| s.to_string());
                            }
                        }
                    }
                }
                if name == "google_drive_token.json" {
                    if let Ok(tok_str) = std::fs::read_to_string(entry.path()) {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&tok_str) {
                            refresh_token_opt = val.get("refresh_token").and_then(|v| v.as_str()).map(|s| s.to_string());
                            if let Some(tok) = val.get("access_token").and_then(|v| v.as_str()) {
                                if client_id_opt.is_none() {
                                    println!("Using access token found in {:?}.", entry.path());
                                    return Some(OAuthTokenManager::with_static_token(tok));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let (Some(cid), Some(sec), Some(rtoken)) = (client_id_opt, client_secret_opt, refresh_token_opt) {
        println!("Using OAuthTokenManager with auto-refresh from client_secret and token files.");
        let bridge = AsyncBridge::default();
        return Some(OAuthTokenManager::new(
            "https://oauth2.googleapis.com/token",
            &cid,
            &sec,
            &rtoken,
            bridge,
        ));
    }

    None
}

#[test]
#[ignore = "Live Google Drive test requiring network access and real OAuth credentials"]
fn test_live_google_drive_roundtrip() {
    let auth = match get_live_auth_manager() {
        Some(a) => a,
        None => {
            println!("Skipping live Google Drive test: credentials not configured.");
            println!("Set TARFS_GDRIVE_ACCESS_TOKEN=\"...\" or credentials in environment.");
            return;
        }
    };

    let test_run_id = uuid::Uuid::new_v4().simple().to_string();
    let vault_name = format!("test_roundtrip_{test_run_id}");
    println!("Connecting to Google Drive inside namespace '{}' with vault: {}", DEFAULT_GDRIVE_NAMESPACE, vault_name);
    let provider = Arc::new(
        GoogleDriveProvider::for_vault(auth, Some(DEFAULT_GDRIVE_NAMESPACE), &vault_name)
            .expect("Failed to create vault folder in Google Drive")
    );
    println!("Scoper bound to vault folder ID: {}", provider.vault_folder_id());

    let layer_id = format!("live_layer_{test_run_id}");
    let test_tar = b"LIVE_GDRIVE_TAR_ENCRYPTED_ARCHIVE_DATA_0123456789ABCDEF";
    let test_idx = b"LIVE_GDRIVE_INDEX_BYTES";

    // 1. Upload layer
    println!("Step 1: Uploading layer {layer_id} via resumable stream...");
    provider.upload_layer(&layer_id, test_tar, test_idx).expect("Failed to upload layer to Google Drive");
    println!("Step 1: Upload succeeded.");

    // 2. Durability check
    println!("Step 2: Checking remote durability...");
    let durable = provider.verify_remote_durability(&layer_id).expect("Failed to verify remote durability");
    assert!(durable, "Layer should be durably stored on Google Drive");
    println!("Step 2: Durability verified.");

    // 3. Range read
    println!("Step 3: Performing Range read on encrypted tar payload...");
    let range = provider.read_layer_range(&layer_id, 5, 10).expect("Range read failed");
    assert_eq!(range, b"GDRIVE_TAR");
    println!("Step 3: Range read verified: {:?}", String::from_utf8_lossy(&range));

    // 4. Publish view heads
    let head1 = format!("head_live_1_{test_run_id}");
    let head2 = format!("head_live_2_{test_run_id}");
    println!("Step 4: Publishing view heads...");
    provider.publish_view_head("live_test_view", &head1, b"HEAD_1_DATA").expect("Failed to publish head1");
    provider.publish_view_head("live_test_view", &head2, b"HEAD_2_DATA").expect("Failed to publish head2");

    let heads = provider.list_view_heads("live_test_view").expect("Failed to list heads");
    assert!(heads.contains(&head1));
    assert!(heads.contains(&head2));
    println!("Step 4: Heads verified: {:?}", heads);

    // 5. Mount record registration
    println!("Step 5: Testing mount lease registration...");
    let mount_id = format!("m_live_{test_run_id}");
    let mount = MountRecord::new(&mount_id, "live_device_1", &head1, "2026-11-11T12:00:00Z", None);
    provider.register_mount("live_test_view", &mount).expect("Failed to register mount");

    let mounts = provider.list_mounts("live_test_view", false).expect("Failed to list mounts");
    assert!(mounts.iter().any(|m| m.mount_id == mount_id));
    println!("Step 5: Active mount verified.");

    // 6. Safe trimming with active lease protection
    println!("Step 6: Testing proof-bound head trimming...");
    let proof = SubsumptionProof::new("live_test_view", &head1, &head2);
    let trimmed = provider.trim_subsumed_head("live_test_view", &head1, &head2, &proof).expect("Trimming check failed");
    assert!(!trimmed, "Active mount lease must protect head1 from trimming");

    // Remove mount and trim
    assert!(provider.remove_mount("live_test_view", &mount_id).expect("Failed to remove mount"));
    let trimmed_now = provider.trim_subsumed_head("live_test_view", &head1, &head2, &proof).expect("Trimming failed");
    assert!(trimmed_now, "head1 should be trimmed after mount removal");

    let remaining_heads = provider.list_view_heads("live_test_view").expect("Failed to list heads");
    assert!(!remaining_heads.contains(&head1), "head1 must be trimmed");
    assert!(remaining_heads.contains(&head2), "head2 must be preserved");
    println!("Step 6: Trimming verified cleanly.");

    // 7. Teardown cleanup: delete the ephemeral test vault folder
    println!("Step 7: Tearing down ephemeral test vault folder...");
    provider.delete_vault().expect("Failed to delete ephemeral test vault");
    println!("Step 7: Test vault cleanly deleted from Google Drive.");

    println!("Live Google Drive roundtrip test PASSED!");
}

#[test]
#[ignore = "Live Google Drive test requiring network access and real OAuth credentials"]
fn test_live_google_drive_e2e_snapshot_unmount_remount() {
    let auth = match get_live_auth_manager() {
        Some(a) => a,
        None => {
            println!("Skipping live Google Drive E2E test: credentials not configured.");
            println!("Set TARFS_GDRIVE_ACCESS_TOKEN=\"...\" or credentials in environment.");
            return;
        }
    };

    // Clean up loose test artifacts from earlier runs in the root folder of Google Drive
    println!("Cleaning up any loose test artifacts from root folder...");
    let root_provider = GoogleDriveProvider::new(auth.clone(), "root");
    if let Ok(cleaned) = root_provider.prune_root_test_artifacts() {
        println!("Cleaned up {cleaned} loose test artifact(s) from root folder.");
    }

    let test_run_id = uuid::Uuid::new_v4().simple().to_string();
    let vault_name = format!("test_e2e_{test_run_id}");
    println!("Creating ephemeral vault '{DEFAULT_GDRIVE_NAMESPACE}/{vault_name}' on Google Drive...");
    let provider = Arc::new(
        GoogleDriveProvider::for_vault(auth, Some(DEFAULT_GDRIVE_NAMESPACE), &vault_name)
            .expect("Failed to create vault folder on Google Drive")
    );
    println!("Bound to vault folder ID: {}", provider.vault_folder_id());
    let view_name = format!("e2e_{test_run_id}");
    let master_passphrase = "live-gdrive-e2e-passphrase-2026";

    // -------------------------------------------------------------
    // PHASE 1: Initialize Vault 1, Mount, Write Data, Snapshot & Unmount
    // -------------------------------------------------------------
    let tmp1 = tempfile::tempdir().unwrap();
    let vault_dir_1 = tmp1.path().join("vault1");
    let cache_dir_1 = tmp1.path().join("cache1");
    let mount_dir_1 = tmp1.path().join("mount1");

    println!("--- Phase 1: Initializing Vault 1 on local disk ---");
    let mgr1 = VaultManager::init_vault(vault_dir_1.clone(), cache_dir_1.clone(), master_passphrase, None)
        .expect("Failed to initialize Vault 1");
    mgr1.set_remote_provider(provider.clone());

    // Save vault header (tarfs.vault) to Google Drive: test overwrite semantics by uploading twice
    let vault_header_bytes = std::fs::read(vault_dir_1.join("tarfs.vault"))
        .expect("Failed to read tarfs.vault header");
    provider.upload_vault_header(b"STALE_OLD_HEADER_TO_BE_OVERWRITTEN")
        .expect("Failed to upload dummy header");
    provider.upload_vault_header(&vault_header_bytes)
        .expect("Failed to upload real tarfs.vault header");
    println!("Phase 1: Uploaded tarfs.vault header to Google Drive (overwrite verified).");

    let view1 = mgr1.open_view(&view_name).expect("Failed to open view1");

    println!("Phase 1: Mounting view '{view_name}' to {:?}", mount_dir_1);
    let mount1 = LocalMountHandle::mount_with_mode(
        view1.clone(),
        mount_dir_1.clone(),
        MountMode::Writable,
        None,
        None,
    ).expect("Failed to create writable mount with active lease on Google Drive");

    // Write test files into mount directory
    let file1_rel = "documents/report.txt";
    let file1_full = mount_dir_1.join(file1_rel);
    std::fs::create_dir_all(file1_full.parent().unwrap()).unwrap();
    let doc_content = b"Google Drive live E2E snapshot and remount verification document.\nLine 2: Data integrity guaranteed!";
    std::fs::write(&file1_full, doc_content).unwrap();

    let file2_rel = "data/binary_test.bin";
    let file2_full = mount_dir_1.join(file2_rel);
    std::fs::create_dir_all(file2_full.parent().unwrap()).unwrap();
    let binary_content: Vec<u8> = (0..4096).map(|i| ((i * 31 + 7) % 256) as u8).collect();
    std::fs::write(&file2_full, &binary_content).unwrap();

    println!("Phase 1: Synchronizing mount projection...");
    mount1.sync().expect("Mount sync failed");

    // Capture original file metadata before snapshot
    let orig_attr1 = view1.getattr(file1_rel).expect("Failed to getattr file1 in view1");
    let orig_attr2 = view1.getattr(file2_rel).expect("Failed to getattr file2 in view1");

    println!("Phase 1: Taking snapshot to Google Drive...");
    let snapshot_report = view1.snapshot("E2E Google Drive Live Snapshot Commit", false)
        .expect("Snapshot to Google Drive failed");
    println!("Phase 1: Snapshot committed with layer ID: {}", snapshot_report.layer_id);

    // Verify remote durability directly on Google Drive
    assert!(provider.verify_remote_durability(&snapshot_report.layer_id).unwrap());
    println!("Phase 1: Confirmed layer durability on Google Drive.");

    // Verify active mount lease is registered on Google Drive
    let mounts_active = provider.list_mounts(&view_name, false)
        .expect("Failed to list mounts");
    assert!(!mounts_active.is_empty(), "Mount lease should be active on Google Drive");
    println!("Phase 1: Confirmed active lease in Google Drive.");

    // Unmount mount1: should clean up active lease on Google Drive
    println!("Phase 1: Unmounting mount1 and releasing lease...");
    mount1.unmount().expect("Failed to unmount mount1");

    // Verify mount lease was removed from Google Drive
    let mounts_after = provider.list_mounts(&view_name, false)
        .expect("Failed to list mounts after unmount");
    assert!(mounts_after.is_empty(), "Mount lease should be removed from Google Drive on unmount");
    println!("Phase 1: Mount lease cleanly removed from Google Drive.");

    // Drop and delete Vault 1 completely to ensure no local caching
    drop(view1);
    drop(mgr1);
    drop(tmp1);
    println!("Phase 1: Vault 1 completely wiped from local storage.");

    // -------------------------------------------------------------
    // PHASE 2: Fresh Vault 2 on separate clean directory, Remount from Google Drive
    // -------------------------------------------------------------
    println!("--- Phase 2: Remounting from Google Drive on clean machine ---");
    let tmp2 = tempfile::tempdir().unwrap();
    let vault_dir_2 = tmp2.path().join("vault2");
    let cache_dir_2 = tmp2.path().join("cache2");
    let mount_dir_2 = tmp2.path().join("mount2");

    std::fs::create_dir_all(&vault_dir_2).unwrap();
    std::fs::create_dir_all(&cache_dir_2).unwrap();

    // Download tarfs.vault header from Google Drive
    println!("Phase 2: Downloading tarfs.vault header from Google Drive...");
    let remote_header = provider.download_vault_header()
        .expect("Failed to download vault header from Google Drive")
        .expect("tarfs.vault header not found on Google Drive");
    std::fs::write(vault_dir_2.join("tarfs.vault"), &remote_header)
        .expect("Failed to write downloaded header to local vault directory");

    // Open vault using the master passphrase
    println!("Phase 2: Opening vault with master passphrase...");
    let mgr2 = VaultManager::open_with_passphrase(vault_dir_2.clone(), cache_dir_2.clone(), master_passphrase)
        .expect("Failed to open vault with passphrase");
    mgr2.set_remote_provider(provider.clone());

    println!("Phase 2: Pulling view '{view_name}' from Google Drive...");
    let view2 = mgr2.open_view(&view_name).expect("Failed to pull and open view from Google Drive");

    println!("Phase 2: Mounting view '{view_name}' from pulled vault to {:?}", mount_dir_2);
    let mount2 = LocalMountHandle::mount_with_mode(
        view2.clone(),
        mount_dir_2.clone(),
        MountMode::Writable,
        None,
        None,
    ).expect("Failed to mount pulled view from Google Drive");

    // Verify all files match byte-for-byte!
    println!("Phase 2: Verifying reconstructed files...");
    let read_file1 = std::fs::read(mount_dir_2.join(file1_rel)).expect("file1 missing in remounted directory");
    assert_eq!(read_file1, doc_content, "file1 content mismatch after Google Drive roundtrip");
    println!("Phase 2: Verified documents/report.txt matches byte-for-byte!");

    let read_file2 = std::fs::read(mount_dir_2.join(file2_rel)).expect("file2 missing in remounted directory");
    assert_eq!(read_file2, binary_content, "file2 binary content mismatch after Google Drive roundtrip");
    println!("Phase 2: Verified data/binary_test.bin matches byte-for-byte!");

    // Also verify direct VFS read
    let vfs_read = view2.read(file1_rel, 0, doc_content.len()).expect("view2 direct read failed");
    assert_eq!(vfs_read, doc_content);
    println!("Phase 2: Direct VFS read matches byte-for-byte!");

    // Verify all file metadata (size, mode, kind, mtime) matches exactly
    println!("Phase 2: Verifying reconstructed file metadata...");
    let restored_attr1 = view2.getattr(file1_rel).expect("Failed to getattr file1 in view2");
    assert_eq!(restored_attr1.kind, orig_attr1.kind, "file1 kind mismatch");
    assert_eq!(restored_attr1.size, orig_attr1.size, "file1 size mismatch");
    assert_eq!(restored_attr1.mode, orig_attr1.mode, "file1 mode/permissions mismatch");
    assert_eq!(restored_attr1.mtime_sec, orig_attr1.mtime_sec, "file1 mtime mismatch");
    println!("Phase 2: documents/report.txt metadata matches exactly (size: {}, mode: {:o}, mtime: {})",
        restored_attr1.size, restored_attr1.mode, restored_attr1.mtime_sec);

    let restored_attr2 = view2.getattr(file2_rel).expect("Failed to getattr file2 in view2");
    assert_eq!(restored_attr2.kind, orig_attr2.kind, "file2 kind mismatch");
    assert_eq!(restored_attr2.size, orig_attr2.size, "file2 size mismatch");
    assert_eq!(restored_attr2.mode, orig_attr2.mode, "file2 mode/permissions mismatch");
    assert_eq!(restored_attr2.mtime_sec, orig_attr2.mtime_sec, "file2 mtime mismatch");
    println!("Phase 2: data/binary_test.bin metadata matches exactly (size: {}, mode: {:o}, mtime: {})",
        restored_attr2.size, restored_attr2.mode, restored_attr2.mtime_sec);

    // Also verify filesystem level metadata on disk
    let disk_meta1 = std::fs::metadata(mount_dir_2.join(file1_rel)).unwrap();
    assert_eq!(disk_meta1.len(), doc_content.len() as u64);
    assert!(disk_meta1.is_file());

    let disk_meta2 = std::fs::metadata(mount_dir_2.join(file2_rel)).unwrap();
    assert_eq!(disk_meta2.len(), binary_content.len() as u64);
    assert!(disk_meta2.is_file());
    println!("Phase 2: Disk filesystem metadata matches exactly!");

    // Clean unmount mount2
    println!("Phase 2: Unmounting mount2...");
    mount2.unmount().expect("Failed to unmount mount2");

    // -------------------------------------------------------------
    // PHASE 3: Teardown Cleanup of Ephemeral Vault
    // -------------------------------------------------------------
    println!("--- Phase 3: Teardown Cleanup ---");
    println!("Deleting ephemeral test vault '{DEFAULT_GDRIVE_NAMESPACE}/{vault_name}' from Google Drive...");
    provider.delete_vault().expect("Failed to delete ephemeral test vault on Google Drive");
    println!("Phase 3: Ephemeral test vault cleanly deleted from Google Drive!");

    println!("Live Google Drive E2E snapshot, unmount, cleanup, and remount test PASSED!");
}
