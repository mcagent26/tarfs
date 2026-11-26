//! Platform-gated live Google Drive / OneDrive desktop sync folder E2E test (`desktop_sync_live`).
//!
//! Run explicitly with:
//! `TARFS_TEST_GDRIVE_DIR="$HOME/Google Drive/My Drive" cargo test -p tarfs-e2e live_desktop_sync -- --ignored --nocapture`

use std::fs;
use std::path::PathBuf;
use tarfs_vfs::VaultManager;
use uuid::Uuid;

struct LiveSyncCleanupGuard(PathBuf);

impl Drop for LiveSyncCleanupGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn discover_live_sync_dir() -> Option<PathBuf> {
    for var in ["TARFS_TEST_GDRIVE_DIR", "TARFS_TEST_ONEDRIVE_DIR"] {
        if let Ok(val) = std::env::var(var) {
            let p = PathBuf::from(val);
            if p.is_dir() {
                return Some(p);
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(home);
        for candidate in [
            home_path.join("Google Drive/My Drive"),
            home_path.join("OneDrive"),
        ] {
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
        let cloud_storage = home_path.join("Library/CloudStorage");
        if let Ok(entries) = fs::read_dir(cloud_storage) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("GoogleDrive-") {
                    let my_drive = entry.path().join("My Drive");
                    if my_drive.is_dir() {
                        return Some(my_drive);
                    }
                } else if name.starts_with("OneDrive-") && entry.path().is_dir() {
                    return Some(entry.path());
                }
            }
        }
    }
    None
}

#[test]
#[ignore = "Requires live Google Drive / OneDrive desktop sync folder"]
fn test_live_desktop_cloud_sync_folder_roundtrip() {
    let Some(sync_root) = discover_live_sync_dir() else {
        eprintln!(
            "Skipping live_desktop_sync test: no Google Drive / OneDrive sync folder detected. \
             Set TARFS_TEST_GDRIVE_DIR or TARFS_TEST_ONEDRIVE_DIR to run."
        );
        return;
    };

    let sandbox_dir = sync_root.join(format!("TarFS_LiveSync_Test_{}", Uuid::new_v4()));
    fs::create_dir_all(&sandbox_dir).unwrap();
    let _cleanup = LiveSyncCleanupGuard(sandbox_dir.clone());

    let vault_dir = sandbox_dir.join("vault");
    let cache_tmp = tempfile::tempdir().unwrap();
    let passphrase = "live-desktop-sync-secret";

    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_tmp.path().join("cache_1"),
        passphrase,
        None,
    )
    .unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("hello_cloud.txt", b"live desktop sync roundtrip")
        .unwrap();
    view.snapshot("live desktop sync commit", false).unwrap();
    drop(view);
    drop(mgr);

    let mgr_reopen = VaultManager::open_with_passphrase(
        vault_dir,
        cache_tmp.path().join("cache_2"),
        passphrase,
    )
    .unwrap();
    let view_reopen = mgr_reopen.open_view("main").unwrap();
    assert_eq!(
        view_reopen.read("hello_cloud.txt", 0, 64).unwrap(),
        b"live desktop sync roundtrip"
    );
}
