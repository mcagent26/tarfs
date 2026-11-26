//! Mode B direct cloud provider (`S3StorageProvider` + `MockTransport`) E2E tests (`multi_mode_b`):
//! header bootstrap (`upload_vault_header`/`download_vault_header`), cross-layer caching,
//! fail-closed corrupt remote sidecar rejection (`E2E-BUG-2b`), and lease-guarded head trimming.

use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};
use tarfs_cloud::{MockTransport, S3Credentials, S3StorageProvider, TransportResponse};
use tarfs_vfs::{MountRecord, RemoteStorageProvider, SubsumptionProof, VaultManager};

fn make_in_memory_s3(
    bucket: &str,
) -> (
    Arc<S3StorageProvider>,
    Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
) {
    let store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let store_ref = store.clone();
    let bucket_prefix = format!("/{bucket}/");

    let transport = MockTransport::new(move |req| {
        let mut map = store_ref.lock().unwrap();
        let url = &req.url;
        let path_and_query = url
            .split("://")
            .nth(1)
            .and_then(|s| s.find('/').map(|i| &s[i..]))
            .unwrap_or("/");

        if req.method == "GET" && path_and_query.contains("list-type=2") {
            let prefix = path_and_query
                .split("prefix=")
                .nth(1)
                .map(|p| p.split('&').next().unwrap_or(""))
                .unwrap_or("")
                .replace("%2F", "/")
                .replace("%2f", "/");

            let mut xml = String::from(r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#);
            for k in map.keys() {
                if k.starts_with(&prefix) {
                    xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                }
            }
            xml.push_str("</ListBucketResult>");
            return Ok(TransportResponse::new(200, xml.into_bytes()));
        }

        let key = path_and_query
            .strip_prefix(&bucket_prefix)
            .unwrap_or(path_and_query.trim_start_matches('/'))
            .split('?')
            .next()
            .unwrap_or("")
            .to_string();

        match req.method.as_str() {
            "PUT" => {
                map.insert(key, req.body.to_vec());
                Ok(TransportResponse::new(200, Vec::new()))
            }
            "GET" => {
                if let Some(bytes) = map.get(&key) {
                    if let Some(range_val) = req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("range")).map(|(_, v)| v.as_str()) {
                        if let Some(spec) = range_val.strip_prefix("bytes=") {
                            let parts: Vec<&str> = spec.split('-').collect();
                            if parts.len() == 2 {
                                let start: usize = parts[0].parse().unwrap_or(0);
                                let end: usize = parts[1].parse().unwrap_or(bytes.len().saturating_sub(1)).min(bytes.len().saturating_sub(1));
                                if start <= end && start < bytes.len() {
                                    return Ok(TransportResponse::new(206, bytes[start..=end].to_vec()));
                                }
                            }
                        }
                    }
                    Ok(TransportResponse::new(200, bytes.clone()))
                } else {
                    Ok(TransportResponse::new(404, b"NoSuchKey".to_vec()))
                }
            }
            "HEAD" => {
                if let Some(bytes) = map.get(&key) {
                    Ok(TransportResponse::new(200, Vec::new())
                        .with_header("content-length", &bytes.len().to_string()))
                } else {
                    Ok(TransportResponse::new(404, Vec::new()))
                }
            }
            "DELETE" => {
                map.remove(&key);
                Ok(TransportResponse::new(204, Vec::new()))
            }
            other => Ok(TransportResponse::new(405, format!("Unsupported {other}").into_bytes())),
        }
    });

    let creds = S3Credentials::new("mock-key", "mock-secret", "us-east-1", Some("http://mock-s3.local".to_string()));
    let provider = Arc::new(S3StorageProvider::with_transport(
        creds,
        bucket,
        "TarFS/modeb-vault",
        Arc::new(transport),
    ));
    (provider, store)
}

#[test]
fn test_mode_b_s3_header_bootstrap_head_trimming_and_corrupt_sidecar_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let (provider, store) = make_in_memory_s3("test-bucket");
    let passphrase = "e2e-mode-b-secret";

    // 1. Client A initializes vault, uploads `tarfs.vault` header to S3, and commits L1 + L2.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let header_bytes = fs::read(vault_a.join("tarfs.vault")).unwrap();
    provider.upload_vault_header(&header_bytes).unwrap();

    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("docs/hello.txt", b"mode-b-hello-v1\n").unwrap();
    let snap1 = view_a.snapshot("L1", false).unwrap();

    // 2. Fresh Mac (Client B) downloads `tarfs.vault` from S3, lists remote views, and pulls "main".
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    let downloaded_header = provider
        .download_vault_header()
        .unwrap()
        .expect("tarfs.vault must exist on Mode B provider");
    fs::write(vault_b.join("tarfs.vault"), downloaded_header).unwrap();

    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let remote_views = provider.list_remote_views().unwrap();
    assert!(remote_views.contains(&"main".to_string()));
    let view_b = mgr_b.pull_view_from_provider("main", provider.as_ref()).unwrap();
    assert_eq!(view_b.read("docs/hello.txt", 0, 64).unwrap(), b"mode-b-hello-v1\n");

    // 3. Register an active mount lease for Client B at L1, then Client A commits L2 and tries to trim L1.
    let lease_b = MountRecord {
        mount_id: "mount-b-1".to_string(),
        client_id: "client-b".to_string(),
        machine_id: Some("mac-b".to_string()),
        session_id: Some("sess-b".to_string()),
        base_head_id: snap1.layer_id.clone(),
        mounted_at: "2026-11-15T00:00:00Z".to_string(),
        expires_at: Some("2099-01-01T00:00:00Z".to_string()),
    };
    provider.register_mount("main", &lease_b).unwrap();

    view_a.write_full_file("docs/v2.txt", b"mode-b-v2\n").unwrap();
    let snap2 = view_a.snapshot("L2", false).unwrap();

    let proof = SubsumptionProof::new("main", &snap1.layer_id, &snap2.layer_id);
    let trimmed_while_mounted = provider
        .trim_subsumed_head("main", &snap1.layer_id, &snap2.layer_id, &proof)
        .unwrap();
    assert!(
        !trimmed_while_mounted,
        "head L1 must NOT be trimmed while Client B holds an active mount lease on L1"
    );

    // Once Client B releases its mount lease, L1 can be trimmed cleanly.
    assert!(provider.remove_mount("main", "mount-b-1").unwrap());
    let trimmed_after_unmount = provider
        .trim_subsumed_head("main", &snap1.layer_id, &snap2.layer_id, &proof)
        .unwrap();
    assert!(trimmed_after_unmount);

    // 4. Verify fail-closed rejection when a remote `.idx.enc` in S3 is corrupted in stream mode (E2E-BUG-2b).
    mgr_b.set_stream_mode(true);
    view_a.write_full_file("docs/v3.txt", b"mode-b-v3\n").unwrap();
    let snap3 = view_a.snapshot("L3", false).unwrap();
    let idx_key = format!("TarFS/modeb-vault/layers/{}.idx.enc", snap3.layer_id);
    {
        let mut map = store.lock().unwrap();
        let bytes = map.get_mut(&idx_key).expect("L3 idx must exist in S3 store");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
    }
    let refresh_res = mgr_b.refresh_remote_tips("main");
    assert!(
        refresh_res.is_err(),
        "refresh_remote_tips in stream mode must fail closed when remote .idx.enc is corrupted"
    );
}

#[test]
#[ignore = "Requires live Google Drive OAuth credentials & outbound HTTPS network"]
fn test_live_mode_b_google_drive_roundtrip() {
    use tarfs_cloud::{AsyncBridge, GoogleDriveProvider, OAuthTokenManager};

    struct DriveFolderCleanupGuard {
        folder_id: String,
        token: zeroize::Zeroizing<String>,
        bridge: AsyncBridge,
    }
    impl Drop for DriveFolderCleanupGuard {
        fn drop(&mut self) {
            let url = format!("https://www.googleapis.com/drive/v3/files/{}", self.folder_id);
            let token = self.token.clone();
            let _ = self.bridge.block_on(async move {
                let client = reqwest::Client::new();
                let _ = client.delete(&url).bearer_auth(&*token).send().await;
                Ok::<(), tarfs_cloud::CloudError>(())
            });
        }
    }

    fn load_gdrive_oauth_creds() -> Option<(String, String, String, String)> {
        if let (Ok(cid), Ok(csec), Ok(rtok)) = (
            std::env::var("TARFS_GDRIVE_CLIENT_ID"),
            std::env::var("TARFS_GDRIVE_CLIENT_SECRET"),
            std::env::var("TARFS_GDRIVE_REFRESH_TOKEN"),
        ) {
            return Some((
                "https://oauth2.googleapis.com/token".to_string(),
                cid,
                csec,
                rtok,
            ));
        }

        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent()?.parent()?;
        let secret_path = workspace_root.join(".local_credentials/google_client_secret.json");
        let token_path = workspace_root.join(".local_credentials/google_drive_token.json");
        if !secret_path.exists() || !token_path.exists() {
            return None;
        }
        let secret_json: serde_json::Value =
            serde_json::from_slice(&fs::read(secret_path).ok()?).ok()?;
        let token_json: serde_json::Value =
            serde_json::from_slice(&fs::read(token_path).ok()?).ok()?;

        let app = secret_json
            .get("web")
            .or_else(|| secret_json.get("installed"))?;
        let cid = app.get("client_id")?.as_str()?.to_string();
        let csec = app.get("client_secret")?.as_str()?.to_string();
        let token_uri = app
            .get("token_uri")
            .and_then(|v| v.as_str())
            .unwrap_or("https://oauth2.googleapis.com/token")
            .to_string();
        let rtok = token_json.get("refresh_token")?.as_str()?.to_string();
        Some((token_uri, cid, csec, rtok))
    }

    let Some((token_uri, client_id, client_secret, refresh_token)) = load_gdrive_oauth_creds()
    else {
        eprintln!(
            "Skipping live Google Drive Mode B test: set TARFS_GDRIVE_* env vars or place \
             google_client_secret.json + google_drive_token.json in .local_credentials/"
        );
        return;
    };

    let bridge = AsyncBridge::default();
    let auth = OAuthTokenManager::new(
        &token_uri,
        &client_id,
        &client_secret,
        &refresh_token,
        bridge.clone(),
    );

    let access_token = auth
        .get_access_token()
        .expect("failed to refresh Google Drive access token");

    let mut _cleanup_guard = None;
    let folder_id = if let Ok(fid) = std::env::var("TARFS_GDRIVE_FOLDER_ID") {
        fid
    } else {
        let folder_name = format!("TarFS_ModeB_E2E_{}", uuid::Uuid::new_v4());
        let tok_clone = access_token.clone();
        let created_id: String = bridge
            .block_on(async move {
                let client = reqwest::Client::new();
                let resp = client
                    .post("https://www.googleapis.com/drive/v3/files")
                    .bearer_auth(&*tok_clone)
                    .json(&serde_json::json!({
                        "name": folder_name,
                        "mimeType": "application/vnd.google-apps.folder"
                    }))
                    .send()
                    .await
                    .map_err(|e| tarfs_cloud::CloudError::Unavailable(e.to_string()))?;
                assert!(
                    resp.status().is_success(),
                    "failed to create temp Google Drive folder: status={}",
                    resp.status()
                );
                let body: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| tarfs_cloud::CloudError::Unavailable(e.to_string()))?;
                Ok::<String, tarfs_cloud::CloudError>(
                    body["id"].as_str().unwrap().to_string(),
                )
            })
            .unwrap();
        _cleanup_guard = Some(DriveFolderCleanupGuard {
            folder_id: created_id.clone(),
            token: access_token,
            bridge,
        });
        created_id
    };

    let provider = Arc::new(GoogleDriveProvider::new(auth, &folder_id));

    let tmp = tempfile::tempdir().unwrap();
    let passphrase = "e2e-live-gdrive-secret";

    // 1. Client A initializes vault, uploads `tarfs.vault`, and commits a snapshot.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    provider
        .upload_vault_header(&fs::read(vault_a.join("tarfs.vault")).unwrap())
        .unwrap();

    let view_a = mgr_a.open_view("main").unwrap();
    view_a
        .write_full_file("live_gdrive.txt", b"live-google-drive-mode-b-ok\n")
        .unwrap();
    view_a.snapshot("live gdrive mode b", false).unwrap();

    // 2. Client B bootstraps from Google Drive via download_vault_header + pull_view_from_provider.
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    let header = provider
        .download_vault_header()
        .unwrap()
        .expect("tarfs.vault must exist in Google Drive folder");
    fs::write(vault_b.join("tarfs.vault"), header).unwrap();

    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let view_b = mgr_b
        .pull_view_from_provider("main", provider.as_ref())
        .unwrap();
    assert_eq!(
        view_b.read("live_gdrive.txt", 0, 64).unwrap(),
        b"live-google-drive-mode-b-ok\n"
    );
}

#[test]
fn test_mode_b_async_bridge_repeated_creation_no_fd_leak() {
    use tarfs_cloud::{AsyncBridge, GoogleDriveProvider, OAuthTokenManager};

    // Exercise 50 cycles of OAuthTokenManager + GoogleDriveProvider (AsyncBridge::default())
    // plus 20 standalone AsyncBridge::new() instances to ensure no FD/thread exhaustion (MACOS-BUG-4).
    for i in 0..50 {
        let auth = OAuthTokenManager::new(
            "https://oauth2.googleapis.com/token",
            &format!("client-{i}"),
            "secret",
            "refresh",
            AsyncBridge::default(),
        );
        let provider = GoogleDriveProvider::new(auth, "folder-id");
        drop(provider);
    }

    for _ in 0..20 {
        let bridge = AsyncBridge::new().expect("AsyncBridge::new should succeed cleanly");
        drop(bridge);
    }
}
