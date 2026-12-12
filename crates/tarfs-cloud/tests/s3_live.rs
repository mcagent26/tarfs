//! Live Amazon S3 / S3-compatible (R2, MinIO) integration test.
//!
//! Marked `#[ignore]` to ensure sandboxed and CI test suites run cleanly offline.
//! Run interactively with live S3 credentials:
//! ```bash
//! TARFS_S3_BUCKET="my-bucket" \
//! TARFS_S3_REGION="us-east-1" \
//! TARFS_S3_ACCESS_KEY="..." \
//! TARFS_S3_SECRET_KEY="..." \
//! cargo test -p tarfs-cloud --test s3_live -- --ignored --nocapture
//! ```
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use tarfs_cloud::*;
use tarfs_tar::LayerRangeReader;
use tarfs_vfs::{MountRecord, RemoteStorageProvider, SubsumptionProof};

fn get_live_s3_config() -> Option<(S3Credentials, String, Option<String>)> {
    let bucket = std::env::var("TARFS_S3_BUCKET").ok()?;
    let region = std::env::var("TARFS_S3_REGION").unwrap_or_else(|_| "us-east-1".to_string());
    let access_key = std::env::var("TARFS_S3_ACCESS_KEY").ok()?;
    let secret_key = std::env::var("TARFS_S3_SECRET_KEY").ok()?;
    let endpoint = std::env::var("TARFS_S3_ENDPOINT").ok().filter(|s| !s.trim().is_empty());
    let namespace = std::env::var("TARFS_S3_NAMESPACE").ok().filter(|s| !s.trim().is_empty());

    if bucket.trim().is_empty() || access_key.trim().is_empty() || secret_key.trim().is_empty() {
        return None;
    }

    let creds = S3Credentials::new(&access_key, &secret_key, &region, endpoint);
    Some((creds, bucket, namespace))
}

struct S3TestVaultGuard {
    provider: Arc<S3StorageProvider>,
    vault_name: String,
}

impl Drop for S3TestVaultGuard {
    fn drop(&mut self) {
        println!(
            "Cleaning up live S3 test vault '{}' (s3://{}/{})...",
            self.vault_name,
            self.provider.bucket(),
            self.provider.prefix()
        );
        if let Err(e) = self.provider.delete_vault() {
            eprintln!(
                "Warning: failed to clean up S3 test vault '{}': {e}",
                self.vault_name
            );
        }
    }
}

#[test]
#[ignore = "Live S3 test requiring network access and real S3/R2/MinIO credentials"]
fn test_live_s3_roundtrip() {
    let Some((creds, bucket, namespace)) = get_live_s3_config() else {
        panic!(
            "Set TARFS_S3_BUCKET, TARFS_S3_ACCESS_KEY, and TARFS_S3_SECRET_KEY to run live S3 test"
        );
    };

    let vault_name = format!("test_vault_{}", uuid::Uuid::new_v4());
    let provider = Arc::new(S3StorageProvider::for_vault(
        creds,
        &bucket,
        namespace.as_deref(),
        &vault_name,
    ));
    let _guard = S3TestVaultGuard {
        provider: provider.clone(),
        vault_name: vault_name.clone(),
    };

    provider
        .test_connection()
        .expect("S3 connection test should succeed");

    let header_bytes = b"TARFS_S3_TEST_HEADER_V1";
    provider
        .upload_vault_header(header_bytes)
        .expect("upload_vault_header");
    let downloaded_header = provider
        .download_vault_header()
        .expect("download_vault_header")
        .expect("header should exist");
    assert_eq!(downloaded_header, header_bytes);

    let layer_id = "layer_0001_s3";
    let payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let idx_bytes = b"idx_payload_s3";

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

    let mount_id = "mount_s3_1";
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
