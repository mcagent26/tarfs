//! Live Microsoft OneDrive integration test.
//!
//! Marked `#[ignore]` to ensure sandboxed and CI test suites run cleanly offline.
//! Run interactively with live OneDrive credentials:
//! ```bash
//! TARFS_ONEDRIVE_ACCESS_TOKEN="EwB..." \
//! cargo test -p tarfs-cloud --test onedrive_live -- --ignored --nocapture
//! ```
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use tarfs_cloud::*;
use tarfs_tar::LayerRangeReader;
use tarfs_vfs::{MountRecord, RemoteStorageProvider, SubsumptionProof};

fn get_live_onedrive_auth() -> Option<OAuthTokenManager> {
    if let Ok(tok) = std::env::var("TARFS_ONEDRIVE_ACCESS_TOKEN") {
        if !tok.trim().is_empty() {
            return Some(OAuthTokenManager::with_static_token(tok.trim()));
        }
    }
    let client_id = std::env::var("TARFS_ONEDRIVE_CLIENT_ID").ok()?;
    let refresh_token = std::env::var("TARFS_ONEDRIVE_REFRESH_TOKEN").ok()?;
    let client_secret = std::env::var("TARFS_ONEDRIVE_CLIENT_SECRET").unwrap_or_default();
    if client_id.trim().is_empty() || refresh_token.trim().is_empty() {
        return None;
    }
    Some(OAuthTokenManager::new(
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        client_id.trim(),
        client_secret.trim(),
        refresh_token.trim(),
        AsyncBridge::default(),
    ))
}

struct OneDriveTestVaultGuard {
    provider: Arc<OneDriveProvider>,
    vault_name: String,
}

impl Drop for OneDriveTestVaultGuard {
    fn drop(&mut self) {
        println!(
            "Cleaning up live OneDrive test vault '{}' ({})...",
            self.vault_name,
            self.provider.vault_root_path()
        );
        if let Err(e) = self.provider.delete_vault() {
            eprintln!(
                "Warning: failed to clean up OneDrive test vault '{}': {e}",
                self.vault_name
            );
        }
    }
}

#[test]
#[ignore = "Live OneDrive test requiring network access and real OAuth credentials"]
fn test_live_onedrive_roundtrip() {
    let Some(auth) = get_live_onedrive_auth() else {
        panic!(
            "Set TARFS_ONEDRIVE_ACCESS_TOKEN (or TARFS_ONEDRIVE_CLIENT_ID + TARFS_ONEDRIVE_REFRESH_TOKEN) to run live OneDrive test"
        );
    };

    let namespace = std::env::var("TARFS_ONEDRIVE_NAMESPACE").ok();
    let vault_name = format!("test_vault_{}", uuid::Uuid::new_v4());
    let provider = Arc::new(OneDriveProvider::for_vault(
        auth.clone(),
        namespace.as_deref(),
        &vault_name,
    ));
    let _guard = OneDriveTestVaultGuard {
        provider: provider.clone(),
        vault_name: vault_name.clone(),
    };

    let (owner, drive_type) = provider
        .test_connection()
        .expect("OneDrive connection test should succeed");
    println!("Connected to OneDrive: owner={owner:?}, drive_type={drive_type:?}");

    let header_bytes = b"TARFS_ONEDRIVE_TEST_HEADER_V1";
    provider
        .upload_vault_header(header_bytes)
        .expect("upload_vault_header");
    let downloaded_header = provider
        .download_vault_header()
        .expect("download_vault_header")
        .expect("header should exist");
    assert_eq!(downloaded_header, header_bytes);

    let layer_id = "layer_0001_onedrive";
    let payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let idx_bytes = b"idx_payload_onedrive";

    let mut writer = provider.stage_layer_writer(layer_id).expect("stage_layer_writer");
    use std::io::Write;
    writer.write_all(payload).expect("write payload");
    writer.commit(idx_bytes).expect("commit layer");

    assert!(provider
        .verify_remote_durability(layer_id)
        .expect("verify_remote_durability"));

    let slice = provider
        .read_layer_range(layer_id, 5, 10)
        .expect("read_layer_range");
    assert_eq!(slice, b"56789ABCDE");

    let head1 = "head_0001";
    let head2 = "head_0002";
    provider
        .publish_view_head("main", head1, b"head1_bytes")
        .expect("publish head1");
    provider
        .publish_view_head("main", head2, b"head2_bytes")
        .expect("publish head2");

    let heads = provider.list_view_heads("main").expect("list_view_heads");
    assert!(heads.contains(&head1.to_string()));
    assert!(heads.contains(&head2.to_string()));

    let mount_id = "mount_od_1";
    let record = MountRecord::new(mount_id, "test-machine", head1, "2026-11-14T12:00:00Z", None);
    provider
        .register_mount("main", &record)
        .expect("register_mount");

    let proof = SubsumptionProof::new("main", head1, head2);
    let trimmed_while_mounted = provider
        .trim_subsumed_head("main", head1, head2, &proof)
        .expect("trim while mounted");
    assert!(!trimmed_while_mounted);

    assert!(provider
        .remove_mount("main", mount_id)
        .expect("remove_mount"));

    let trimmed_after_unmount = provider
        .trim_subsumed_head("main", head1, head2, &proof)
        .expect("trim after unmount");
    assert!(trimmed_after_unmount);
}
