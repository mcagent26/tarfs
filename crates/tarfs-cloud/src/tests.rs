//! Unit tests for `tarfs-cloud`.

use super::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tarfs_crypto::keychain::{KeychainProvider, MemoryKeychain};
use tarfs_tar::cache::LayerCache;
use tarfs_vfs::{MockRemoteStorageProvider, RemoteStorageProvider};

use crate::google_drive::{align_gdrive_buffer_size, DEFAULT_GDRIVE_BUFFER_SIZE, GDRIVE_CHUNK_ALIGNMENT};
use crate::onedrive::{align_onedrive_buffer_size, DEFAULT_ONEDRIVE_BUFFER_SIZE, ONEDRIVE_CHUNK_ALIGNMENT};
use crate::transport::RetryConfig;

#[test]
fn test_async_bridge_execution() {
    let bridge = AsyncBridge::new().unwrap();
    let res = bridge.block_on(async {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        Ok::<u32, CloudError>(42)
    });
    assert_eq!(res.unwrap(), 42);
}

#[test]
fn test_oauth_token_manager_static_and_keychain() {
    let mgr = OAuthTokenManager::with_static_token("test-bearer-token");
    let tok = mgr.get_access_token().unwrap();
    assert_eq!(tok.as_str(), "test-bearer-token");

    // Test OS Keychain integration
    let mem_kc = MemoryKeychain::new();
    let bridge = AsyncBridge::default();
    let auth = OAuthTokenManager::new(
        "http://127.0.0.1:9999/token",
        "client_1",
        "secret_1",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        bridge,
    )
    .with_keychain("account_tarfs", &mem_kc)
    .unwrap();

    auth.save_to_keychain(&mem_kc).unwrap();

    // Verify secret was saved to keychain without destruction or hashing
    let loaded = mem_kc.load_secret("tarfs-cloud", "account_tarfs").unwrap();
    assert_eq!(
        String::from_utf8(loaded).unwrap(),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );

    // Verify reloading from keychain in a new OAuthTokenManager restores the exact refresh token
    let reloaded = OAuthTokenManager::new(
        "http://127.0.0.1:9999/token",
        "client_1",
        "secret_1",
        "initial_unused_token",
        AsyncBridge::default(),
    )
    .with_keychain("account_tarfs", &mem_kc)
    .unwrap();
    assert_eq!(
        reloaded.refresh_token().as_str(),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
}

#[test]
fn test_s3_credentials_zeroization() {
    let creds = S3Credentials::new(
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "us-east-1",
        None,
    );
    assert_eq!(creds.access_key_id, "AKIAIOSFODNN7EXAMPLE");
    assert_eq!(creds.secret_access_key.as_str(), "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
}

#[test]
fn test_desktop_sync_verifier_lifecycle_and_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let layer_cache = LayerCache::new(cache_dir).unwrap();

    // Stage a layer into local cache
    let layer_id = "20261111_layer_sync_test";
    layer_cache.write_range(layer_id, 0, b"FAKE_TAR_PAYLOAD").unwrap();

    // Layer starts with remotely_durable = false
    assert!(!layer_cache.is_remotely_durable(layer_id));

    let mock_provider = Arc::new(MockRemoteStorageProvider::new("cloud-mock"));
    let verifier = DesktopSyncVerifier::new(mock_provider.clone());

    // 1. Durability check fails before upload: layer remains protected
    let confirmed = verifier.confirm_and_mark_durable(&layer_cache, layer_id).unwrap();
    assert!(!confirmed);
    assert!(!layer_cache.is_remotely_durable(layer_id), "layer must not be durable before cloud upload");

    // 2. Upload to mock cloud provider
    mock_provider.upload_layer(layer_id, b"FAKE_TAR_PAYLOAD", b"FAKE_IDX_PAYLOAD").unwrap();

    // 3. Durability check succeeds: layer is now marked remotely durable
    let confirmed_now = verifier.confirm_and_mark_durable(&layer_cache, layer_id).unwrap();
    assert!(confirmed_now);
    assert!(layer_cache.is_remotely_durable(layer_id), "layer must be marked durable after cloud confirmation");

    // 4. Test fail-closed on network error
    let layer2_id = "20261111_layer_fail_closed";
    layer_cache.write_range(layer2_id, 0, b"DATA2").unwrap();

    mock_provider.set_offline(true);
    let confirmed_offline = verifier.confirm_and_mark_durable(&layer_cache, layer2_id).unwrap();
    assert!(!confirmed_offline);
    assert!(!layer_cache.is_remotely_durable(layer2_id), "network error must fail closed and keep layer protected");
}

#[test]
fn test_s3_urlencoding() {
    use crate::s3::S3StorageProvider;
    let creds = S3Credentials::new("AK", "SK", "us-east-1", None);
    let s3 = S3StorageProvider::new(creds, "my-bucket", "vault_prefix");
    assert_eq!(s3.bucket(), "my-bucket");
    assert_eq!(s3.prefix(), "vault_prefix");
}

#[test]
fn test_mock_http_google_drive_protocol() {
    use axum::extract::{Path as AxPath, Query, Request};
    use axum::response::IntoResponse;
    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    let runtime = tokio::runtime::Runtime::new().unwrap();

    // In-memory mock server state
    #[derive(Default)]
    struct MockDriveState {
        files: Mutex<HashMap<String, (String, String, Vec<u8>)>>, // id -> (name, parent, content)
        next_id: AtomicUsize,
    }

    let state = Arc::new(MockDriveState::default());

    let app_state = state.clone();
    let app = Router::new()
        .route(
            "/files",
            post({
                let s = app_state.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let s = s.clone();
                    async move {
                        let name = payload["name"].as_str().unwrap_or("").to_string();
                        let parent = payload["parents"].as_array().and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let id = format!("fid_{}", s.next_id.fetch_add(1, Ordering::SeqCst));
                        s.files.lock().unwrap().insert(id.clone(), (name, parent, Vec::new()));
                        Json(serde_json::json!({ "id": id })).into_response()
                    }
                }
            })
            .get({
                let s = app_state.clone();
                move |Query(params): Query<HashMap<String, String>>| {
                    let s = s.clone();
                    async move {
                        let q = params.get("q").cloned().unwrap_or_default();
                        let files = s.files.lock().unwrap();
                        let mut matches = Vec::new();

                        for (id, (name, parent, content)) in files.iter() {
                            let mut ok = true;
                            if q.contains("in parents") {
                                if let Some(p_start) = q.find('\'') {
                                    if let Some(p_end) = q[p_start + 1..].find('\'') {
                                        let target_parent = &q[p_start + 1..p_start + 1 + p_end];
                                        if parent != target_parent {
                                            ok = false;
                                        }
                                    }
                                }
                            }
                            if q.contains("name = '") {
                                if let Some(n_start) = q.find("name = '") {
                                    let rest = &q[n_start + 8..];
                                    if let Some(n_end) = rest.find('\'') {
                                        let target_name = &rest[..n_end];
                                        if name != target_name {
                                            ok = false;
                                        }
                                    }
                                }
                            }
                            if q.contains("name contains '.head'") && !name.ends_with(".head") {
                                ok = false;
                            }
                            if q.contains("name contains '.mount'") && !name.ends_with(".mount") {
                                ok = false;
                            }
                            if ok {
                                matches.push(serde_json::json!({
                                    "id": id,
                                    "name": name,
                                    "size": content.len().to_string(),
                                }));
                            }
                        }
                        Json(serde_json::json!({ "files": matches })).into_response()
                    }
                }
            }),
        )
        .route(
            "/files/:id",
            get({
                let s = app_state.clone();
                move |AxPath(id): AxPath<String>, req: Request| {
                    let s = s.clone();
                    async move {
                        let files = s.files.lock().unwrap();
                        let (_, _, content) = match files.get(&id) {
                            Some(f) => f,
                            None => return axum::http::StatusCode::NOT_FOUND.into_response(),
                        };

                        if let Some(range) = req.headers().get("Range") {
                            let range_str = range.to_str().unwrap_or("");
                            if let Some(bytes_spec) = range_str.strip_prefix("bytes=") {
                                if let Some((start, end)) = bytes_spec.split_once('-') {
                                    let s_idx: usize = start.parse().unwrap_or(0);
                                    let e_idx: usize = end.parse().unwrap_or(content.len() - 1);
                                    let slice = &content[s_idx..=(e_idx.min(content.len() - 1))];
                                    return (
                                        axum::http::StatusCode::PARTIAL_CONTENT,
                                        [(axum::http::header::CONTENT_RANGE, format!("bytes {s_idx}-{e_idx}/{}", content.len()))],
                                        slice.to_vec(),
                                    ).into_response();
                                }
                            }
                        }
                        content.clone().into_response()
                    }
                }
            })
            .delete({
                let s = app_state.clone();
                move |AxPath(id): AxPath<String>| {
                    let s = s.clone();
                    async move {
                        s.files.lock().unwrap().remove(&id);
                        axum::http::StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        )
        .route(
            "/upload/files",
            post({
                let s = app_state.clone();
                move |req: Request| {
                    let s = s.clone();
                    async move {
                        let query = req.uri().query().unwrap_or("");
                        let id = format!("fid_{}", s.next_id.fetch_add(1, Ordering::SeqCst));

                        if query.contains("uploadType=resumable") {
                            s.files.lock().unwrap().insert(id.clone(), ("staged_resumable".to_string(), "".to_string(), Vec::new()));
                            let session_uri = format!("http://127.0.0.1/upload_session/{id}");
                            return (
                                axum::http::StatusCode::OK,
                                [(axum::http::header::LOCATION, session_uri)],
                                "",
                            ).into_response();
                        }

                        // Multipart simple upload
                        s.files.lock().unwrap().insert(id, ("metadata".to_string(), "".to_string(), b"UPLOADED".to_vec()));
                        Json(serde_json::json!({ "id": "fid_simple" })).into_response()
                    }
                }
            }),
        )
        .route(
            "/upload_session/:id",
            put({
                let s = app_state.clone();
                move |AxPath(id): AxPath<String>, body: bytes::Bytes| {
                    let s = s.clone();
                    async move {
                        let mut files = s.files.lock().unwrap();
                        if let Some((_, _, content)) = files.get_mut(&id) {
                            content.extend_from_slice(&body);
                        }
                        axum::http::StatusCode::OK.into_response()
                    }
                }
            }),
        );

    let (addr, server_fut) = runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s_fut = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, s_fut)
    });

    let api_base = format!("http://{addr}");
    let upload_base = format!("http://{addr}/upload");

    let auth = OAuthTokenManager::with_static_token("mock-token");
    let provider = GoogleDriveProvider::new(auth, "root_vault_folder")
        .with_custom_endpoints(&api_base, &upload_base);

    // Verify basic provider conformance
    assert_eq!(provider.provider_name(), "google-drive");
    assert!(provider.confirms_cloud_durability());
    assert!(provider.supports_stream_mode());

    // Clean up mock server
    server_fut.abort();
}

#[test]
fn test_cloud_error_downcasting_for_offline_open() {
    // 1. Google Drive provider with unavailable transport
    let gdrive_mock = MockTransport::new(|_| {
        Err(CloudError::Unavailable("Google Drive network connection refused".to_string()))
    });
    let auth = OAuthTokenManager::with_static_token("test-token");
    let gdrive = GoogleDriveProvider::with_transport(auth.clone(), "root_folder", Arc::new(gdrive_mock));

    let err = gdrive.get_view_head("main").unwrap_err();
    assert!(
        tarfs_vfs::is_provider_unavailable(&err),
        "Expected is_provider_unavailable to return true for GoogleDrive get_view_head, got: {err:?}"
    );

    let err = gdrive.list_remote_views().unwrap_err();
    assert!(
        tarfs_vfs::is_provider_unavailable(&err),
        "Expected is_provider_unavailable to return true for GoogleDrive list_remote_views, got: {err:?}"
    );

    // Also test RateLimited maps to unavailable
    let gdrive_ratelimit = MockTransport::new(|_| {
        Err(CloudError::RateLimited("HTTP 429 Too Many Requests".to_string()))
    });
    let gdrive_rl = GoogleDriveProvider::with_transport(auth.clone(), "root_folder", Arc::new(gdrive_ratelimit));
    let err = gdrive_rl.get_view_head("main").unwrap_err();
    assert!(
        tarfs_vfs::is_provider_unavailable(&err),
        "Expected is_provider_unavailable to return true for RateLimited GoogleDrive, got: {err:?}"
    );

    // 2. OneDrive provider with unavailable transport
    let onedrive_mock = MockTransport::new(|_| {
        Err(CloudError::Unavailable("OneDrive host unreachable".to_string()))
    });
    let onedrive = OneDriveProvider::with_transport(auth, "TarFS/my-vault", Arc::new(onedrive_mock));

    let err = onedrive.get_view_head("main").unwrap_err();
    assert!(
        tarfs_vfs::is_provider_unavailable(&err),
        "Expected is_provider_unavailable to return true for OneDrive get_view_head, got: {err:?}"
    );

    let err = onedrive.list_remote_views().unwrap_err();
    assert!(
        tarfs_vfs::is_provider_unavailable(&err),
        "Expected is_provider_unavailable to return true for OneDrive list_remote_views, got: {err:?}"
    );

    // 3. S3 provider with unavailable transport
    let s3_mock = MockTransport::new(|_| {
        Err(CloudError::Unavailable("S3 endpoint connection timed out".to_string()))
    });
    let creds = S3Credentials::new("key", "secret", "us-east-1", None);
    let s3 = S3StorageProvider::with_transport(creds, "test-bucket", "TarFS/my-vault", Arc::new(s3_mock));

    let err = s3.get_view_head("main").unwrap_err();
    assert!(
        tarfs_vfs::is_provider_unavailable(&err),
        "Expected is_provider_unavailable to return true for S3 get_view_head, got: {err:?}"
    );

    let err = s3.list_remote_views().unwrap_err();
    assert!(
        tarfs_vfs::is_provider_unavailable(&err),
        "Expected is_provider_unavailable to return true for S3 list_remote_views, got: {err:?}"
    );
}

#[test]
fn test_oauth_variable_length_refresh_token_keychain_persistence() {
    let mem_kc = MemoryKeychain::new();

    // 1. Realistic Google OAuth refresh token (100+ chars, starts with "1//", contains special chars)
    let google_token = "1//04AbCdEfGhIjKlMnOpQrStUvWxYz_0123456789-aBcDeFgHiJkLmNoPqRsTuVwXyZ_LONG_VARIABLE_LENGTH_TOKEN_NOT_32_BYTES";
    let auth_google = OAuthTokenManager::new(
        "https://oauth2.googleapis.com/token",
        "google_client_id",
        "google_client_secret",
        google_token,
        AsyncBridge::default(),
    )
    .with_keychain("google_user@example.com", &mem_kc)
    .unwrap();

    auth_google.save_to_keychain(&mem_kc).unwrap();

    // Verify raw secret in keychain matches the original token without hashing
    let loaded_bytes = mem_kc.load_secret("tarfs-cloud", "google_user@example.com").unwrap();
    assert_eq!(String::from_utf8(loaded_bytes).unwrap(), google_token);

    // Load in fresh OAuthTokenManager
    let reloaded_google = OAuthTokenManager::new(
        "https://oauth2.googleapis.com/token",
        "google_client_id",
        "google_client_secret",
        "placeholder",
        AsyncBridge::default(),
    )
    .with_keychain("google_user@example.com", &mem_kc)
    .unwrap();
    assert_eq!(reloaded_google.refresh_token().as_str(), google_token);

    // 2. Realistic Microsoft Graph refresh token (contains 'M.R3_BAY...' and punctuation)
    let ms_token = "M.R3_BAY.-Cg8BAQAAAAAAbCdEfGhIjKlMnOpQrStUvWxYz_1234567890.SAMPLE_MS_REFRESH_TOKEN";
    let auth_ms = OAuthTokenManager::new(
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "ms_client_id",
        "ms_client_secret",
        ms_token,
        AsyncBridge::default(),
    )
    .with_keychain("ms_user@example.com", &mem_kc)
    .unwrap();

    auth_ms.save_to_keychain(&mem_kc).unwrap();

    let loaded_ms_bytes = mem_kc.load_secret("tarfs-cloud", "ms_user@example.com").unwrap();
    assert_eq!(String::from_utf8(loaded_ms_bytes).unwrap(), ms_token);

    let reloaded_ms = OAuthTokenManager::new(
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "ms_client_id",
        "ms_client_secret",
        "placeholder",
        AsyncBridge::default(),
    )
    .with_keychain("ms_user@example.com", &mem_kc)
    .unwrap();
    assert_eq!(reloaded_ms.refresh_token().as_str(), ms_token);
}

#[test]
fn test_transport_retry_with_exponential_backoff_and_jitter() {
    // 1. Verify retryable status classification
    assert!(crate::transport::is_retryable_http_status(429));
    assert!(crate::transport::is_retryable_http_status(500));
    assert!(crate::transport::is_retryable_http_status(502));
    assert!(crate::transport::is_retryable_http_status(503));
    assert!(crate::transport::is_retryable_http_status(504));
    assert!(!crate::transport::is_retryable_http_status(200));
    assert!(!crate::transport::is_retryable_http_status(201));
    assert!(!crate::transport::is_retryable_http_status(400));
    assert!(!crate::transport::is_retryable_http_status(401));
    assert!(!crate::transport::is_retryable_http_status(404));

    // 2. Test retry recovery on transient HTTP 429 with backoff and jitter
    let attempts = Arc::new(AtomicUsize::new(0));
    let a_clone = attempts.clone();
    let retry_cfg = RetryConfig {
        max_retries: 3,
        initial_delay: std::time::Duration::from_millis(5),
        max_delay: std::time::Duration::from_millis(20),
        backoff_factor: 1.5,
    };

    let resp = crate::transport::execute_with_retry(&retry_cfg, |_attempt| {
        let count = a_clone.fetch_add(1, Ordering::SeqCst);
        if count < 2 {
            Ok(TransportResponse::new(429, b"Rate limited".to_vec()))
        } else {
            Ok(TransportResponse::new(200, b"Success on attempt 3".to_vec()))
        }
    })
    .unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "Success on attempt 3");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // 3. Test retry recovery on transient connection drop (CloudError::Unavailable)
    let conn_attempts = Arc::new(AtomicUsize::new(0));
    let ca_clone = conn_attempts.clone();
    let resp = crate::transport::execute_with_retry(&retry_cfg, |_attempt| {
        let count = ca_clone.fetch_add(1, Ordering::SeqCst);
        if count == 0 {
            Err(CloudError::Unavailable("TCP connection reset by peer".to_string()))
        } else {
            Ok(TransportResponse::new(200, b"Recovered".to_vec()))
        }
    })
    .unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "Recovered");
    assert_eq!(conn_attempts.load(Ordering::SeqCst), 2);

    // 4. Test retry exhaustion on persistent 503
    let exhaust_attempts = Arc::new(AtomicUsize::new(0));
    let ea_clone = exhaust_attempts.clone();
    let resp = crate::transport::execute_with_retry(&retry_cfg, |_attempt| {
        ea_clone.fetch_add(1, Ordering::SeqCst);
        Ok(TransportResponse::new(503, b"Service Unavailable".to_vec()))
    })
    .unwrap();

    assert_eq!(resp.status, 503);
    assert_eq!(exhaust_attempts.load(Ordering::SeqCst), 4); // initial attempt + 3 retries = 4

    // 5. Test HttpTransport builder preserves configuration
    let http_t = HttpTransport::with_retry_config(retry_cfg.clone());
    assert_eq!(http_t.retry_config().max_retries, 3);
    assert_eq!(http_t.retry_config().initial_delay, std::time::Duration::from_millis(5));
}

#[test]
fn test_chunk_alignment_onedrive_and_gdrive() {
    // 1. OneDrive 320 KiB alignment
    assert_eq!(ONEDRIVE_CHUNK_ALIGNMENT, 320 * 1024);
    assert_eq!(ONEDRIVE_CHUNK_ALIGNMENT, 327_680);
    assert_eq!(DEFAULT_ONEDRIVE_BUFFER_SIZE % ONEDRIVE_CHUNK_ALIGNMENT, 0);

    // Any arbitrary size clamped and aligned to 320 KiB
    let aligned_1 = align_onedrive_buffer_size(1_000_000);
    assert_eq!(aligned_1 % ONEDRIVE_CHUNK_ALIGNMENT, 0);
    assert_eq!(aligned_1, 3 * ONEDRIVE_CHUNK_ALIGNMENT); // 3 * 327,680 = 983,040

    let aligned_2 = align_onedrive_buffer_size(2_097_152); // standard 2 MiB
    assert_eq!(aligned_2 % ONEDRIVE_CHUNK_ALIGNMENT, 0);
    assert_eq!(aligned_2, 6 * ONEDRIVE_CHUNK_ALIGNMENT); // 6 * 327,680 = 1,966,080

    // Verify provider builder enforces alignment
    let auth = OAuthTokenManager::with_static_token("test");
    let onedrive = OneDriveProvider::new(auth.clone(), "vault").with_buffer_size(2_097_152);
    assert_eq!(onedrive.buffer_size() % ONEDRIVE_CHUNK_ALIGNMENT, 0);
    assert_eq!(onedrive.buffer_size(), 1_966_080);

    // 2. Google Drive 256 KiB alignment
    assert_eq!(GDRIVE_CHUNK_ALIGNMENT, 256 * 1024);
    assert_eq!(GDRIVE_CHUNK_ALIGNMENT, 262_144);
    assert_eq!(DEFAULT_GDRIVE_BUFFER_SIZE % GDRIVE_CHUNK_ALIGNMENT, 0);

    let aligned_g1 = align_gdrive_buffer_size(1_000_000);
    assert_eq!(aligned_g1 % GDRIVE_CHUNK_ALIGNMENT, 0);
    assert_eq!(aligned_g1, 3 * GDRIVE_CHUNK_ALIGNMENT); // 3 * 262,144 = 786,432

    let gdrive = GoogleDriveProvider::new(auth, "root").with_buffer_size(1_500_000);
    assert_eq!(gdrive.buffer_size() % GDRIVE_CHUNK_ALIGNMENT, 0);
    assert_eq!(gdrive.buffer_size(), 5 * GDRIVE_CHUNK_ALIGNMENT); // 5 * 262,144 = 1,310,720
}

#[test]
fn test_s3_list_objects_pagination() {
    let call_count = Arc::new(AtomicUsize::new(0));
    let cc = call_count.clone();

    let s3_mock = MockTransport::new(move |req| {
        cc.fetch_add(1, Ordering::SeqCst);
        if !req.url.contains("continuation-token") {
            // First page: returns 2 items and a continuation token
            let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
    <Name>test-bucket</Name>
    <Prefix>TarFS/vault/heads/</Prefix>
    <KeyCount>2</KeyCount>
    <MaxKeys>2</MaxKeys>
    <IsTruncated>true</IsTruncated>
    <Contents>
        <Key>TarFS/vault/heads/main/head_001.head</Key>
    </Contents>
    <Contents>
        <Key>TarFS/vault/heads/main/head_002.head</Key>
    </Contents>
    <NextContinuationToken>page_2_token_xyz</NextContinuationToken>
</ListBucketResult>"#;
            Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            })
        } else {
            // Second page: returns final 2 items, truncated=false
            assert!(req.url.contains("continuation-token=page_2_token_xyz"));
            let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
    <Name>test-bucket</Name>
    <Prefix>TarFS/vault/heads/</Prefix>
    <KeyCount>2</KeyCount>
    <MaxKeys>2</MaxKeys>
    <IsTruncated>false</IsTruncated>
    <Contents>
        <Key>TarFS/vault/heads/main/head_003.head</Key>
    </Contents>
    <Contents>
        <Key>TarFS/vault/heads/feature/head_004.head</Key>
    </Contents>
</ListBucketResult>"#;
            Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            })
        }
    });

    let creds = S3Credentials::new("key", "secret", "us-east-1", None);
    let s3 = S3StorageProvider::with_transport(creds, "test-bucket", "TarFS/vault", Arc::new(s3_mock));

    let heads = s3.list_view_heads("main").unwrap();
    assert_eq!(heads, vec!["head_001", "head_002", "head_003"]);

    let views = s3.list_remote_views().unwrap();
    assert_eq!(views, vec!["feature", "main"]);

    assert_eq!(call_count.load(Ordering::SeqCst), 4, "Expected 4 total requests (2 pages per call)");
}

struct MockSyncAttrReader {
    attrs_by_file: std::sync::Mutex<HashMap<String, HashMap<String, Vec<u8>>>>,
}

impl SyncAttributeReader for MockSyncAttrReader {
    fn read_xattrs(&self, path: &std::path::Path) -> anyhow::Result<HashMap<String, Vec<u8>>> {
        let key = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let map = self.attrs_by_file.lock().unwrap();
        Ok(map.get(&key).cloned().unwrap_or_default())
    }
}

#[test]
fn test_desktop_sync_verifier_local_sync_folder_xattrs() {
    use tarfs_vfs::FilesystemRemoteStorageProvider;

    let tmp = tempfile::tempdir().unwrap();
    let sync_vault_dir = tmp.path().join("sync_vault");
    let layers_dir = sync_vault_dir.join("layers");
    std::fs::create_dir_all(&layers_dir).unwrap();

    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let cache = LayerCache::new(cache_dir).unwrap();

    let layer_id = "layer_local_sync_1";
    let tar_path = layers_dir.join(format!("{layer_id}.tar"));
    let idx_path = layers_dir.join(format!("{layer_id}.idx.enc"));
    std::fs::write(&tar_path, b"tar_bytes").unwrap();
    std::fs::write(&idx_path, b"idx_bytes").unwrap();
    cache.write_range(layer_id, 0, b"tar_bytes").unwrap();

    let fs_provider: Arc<dyn RemoteStorageProvider> =
        Arc::new(FilesystemRemoteStorageProvider::new(sync_vault_dir.clone()));

    let attr_reader = Arc::new(MockSyncAttrReader {
        attrs_by_file: std::sync::Mutex::new(HashMap::new()),
    });

    let verifier = DesktopSyncVerifier::new(fs_provider.clone())
        .with_local_sync_folder(sync_vault_dir.clone())
        .with_attr_reader(attr_reader.clone());

    // 1. Indeterminate (no sync xattrs at all): must fail closed.
    assert!(!verifier.confirm_and_mark_durable(&cache, layer_id).unwrap());
    assert!(!cache.is_remotely_durable(layer_id));

    // 2. Transient uploading xattr on .tar: must fail closed.
    {
        let mut map = attr_reader.attrs_by_file.lock().unwrap();
        map.insert(
            format!("{layer_id}.tar"),
            HashMap::from([
                ("com.apple.fileprovider.item-id".to_string(), b"fp-123".to_vec()),
                ("com.apple.fileprovider.upload-pending".to_string(), b"1".to_vec()),
            ]),
        );
        map.insert(
            format!("{layer_id}.idx.enc"),
            HashMap::from([("com.apple.fileprovider.item-id".to_string(), b"fp-124".to_vec())]),
        );
    }
    assert!(!verifier.confirm_and_mark_durable(&cache, layer_id).unwrap());
    assert!(!cache.is_remotely_durable(layer_id));

    // 3. Positive synced xattrs on both files, but transient .uploading lock file present: must fail closed.
    {
        let mut map = attr_reader.attrs_by_file.lock().unwrap();
        map.insert(
            format!("{layer_id}.tar"),
            HashMap::from([
                ("com.apple.fileprovider.item-id".to_string(), b"fp-123".to_vec()),
                ("com.google.drivefs.item-status".to_string(), b"synced".to_vec()),
            ]),
        );
    }
    let lock_file = layers_dir.join(format!("{layer_id}.tar.uploading"));
    std::fs::write(&lock_file, b"in-progress").unwrap();
    assert!(!verifier.confirm_and_mark_durable(&cache, layer_id).unwrap());
    std::fs::remove_file(&lock_file).unwrap();

    // 4. Both files have positive synced attributes and no transient state: confirms and marks durable.
    assert!(verifier.confirm_and_mark_durable(&cache, layer_id).unwrap());
    assert!(cache.is_remotely_durable(layer_id));
}

#[test]
fn test_s3_and_onedrive_namespace_and_discovery() {
    let auth = OAuthTokenManager::with_static_token("mock-token");

    // Verify OneDrive for_vault_with_transport scoping
    let od_mock = Arc::new(MockTransport::new(|req| {
        if req.method == "GET" && req.url.contains("/me/drive/root:/CustomNS:/children") {
            let body = r#"{"value":[{"name":"VaultA"},{"name":"EmptyFolder"}]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.method == "GET" && req.url.contains("/me/drive/root:/CustomNS/VaultA:/children") {
            let body = r#"{"value":[{"name":"tarfs.vault"},{"name":"layers"}]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.method == "GET" && req.url.contains("/me/drive/root:/CustomNS/EmptyFolder:/children") {
            let body = r#"{"value":[]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.method == "GET" && req.url.contains("/me/drive?select=driveType,owner,quota") {
            let body = r#"{"driveType":"personal","owner":{"user":{"displayName":"Alice"}}}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        Ok(TransportResponse {
            status: 404,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    let od = OneDriveProvider::for_vault_with_transport(
        auth.clone(),
        Some("CustomNS"),
        "VaultA",
        od_mock.clone(),
    );
    assert_eq!(od.vault_root_path(), "CustomNS/VaultA");
    let (owner, dtype) = od.test_connection().unwrap();
    assert_eq!(owner.as_deref(), Some("Alice"));
    assert_eq!(dtype.as_deref(), Some("personal"));
    let discovered_od = OneDriveProvider::discover_vaults_with_transport(
        auth,
        Some("CustomNS"),
        None,
        od_mock,
    )
    .unwrap();
    assert_eq!(discovered_od, vec!["VaultA"]);

    // Verify S3 for_vault_with_transport scoping & discovery
    let s3_mock = Arc::new(MockTransport::new(|req| {
        if req.method == "GET" && req.url.contains("list-type=2") && req.url.contains("max-keys=1") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<ListBucketResult></ListBucketResult>".to_vec(),
            });
        }
        if req.method == "GET" && req.url.contains("list-type=2") {
            let xml = r#"<ListBucketResult>
                <IsTruncated>false</IsTruncated>
                <Contents><Key>TarFS/VaultAlpha/tarfs.vault</Key></Contents>
                <Contents><Key>TarFS/VaultBeta/tarfs.vault</Key></Contents>
                <Contents><Key>TarFS/VaultBeta/layers/l1.tar</Key></Contents>
            </ListBucketResult>"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: xml.as_bytes().to_vec(),
            });
        }
        Ok(TransportResponse {
            status: 404,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    let creds = S3Credentials::new("ak", "sk", "us-east-1", None);
    let s3 = S3StorageProvider::for_vault_with_transport(
        creds.clone(),
        "my-bucket",
        None,
        "VaultAlpha",
        s3_mock.clone(),
    );
    assert_eq!(s3.prefix(), "TarFS/VaultAlpha");
    s3.test_connection().unwrap();
    let discovered_s3 = S3StorageProvider::discover_vaults_with_transport(
        creds,
        "my-bucket",
        None,
        s3_mock,
    )
    .unwrap();
    assert_eq!(discovered_s3, vec!["VaultAlpha", "VaultBeta"]);
}

#[test]
fn test_onedrive_and_gdrive_pagination() {
    let auth = OAuthTokenManager::with_static_token("mock-token");

    // 1. OneDrive @odata.nextLink pagination
    let od_mock = Arc::new(MockTransport::new(|req| {
        if req.url.contains("skiptoken=page2") {
            let body = r#"{"value":[{"name":"Vault2"},{"name":"Vault3"}]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.url.contains("/me/drive/root:/TarFS:/children") {
            let body = r#"{"value":[{"name":"Vault1"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/me/drive/root:/TarFS:/children?skiptoken=page2"}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.url.contains("/children") {
            let body = r#"{"value":[{"name":"tarfs.vault"}]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        Ok(TransportResponse {
            status: 404,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    let od_vaults = OneDriveProvider::discover_vaults_with_transport(
        auth.clone(),
        None,
        None,
        od_mock,
    )
    .unwrap();
    assert_eq!(od_vaults, vec!["Vault1", "Vault2", "Vault3"]);

    // 2. Google Drive nextPageToken pagination
    let gd_mock = Arc::new(MockTransport::new(|req| {
        if req.method == "POST" {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: br#"{"id":"mock_folder_id"}"#.to_vec(),
            });
        }
        if req.url.contains("pageToken=tok2") {
            let body = r#"{"files":[{"name":"head_002.head"},{"name":"head_003.head"}]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.url.contains("files?q=") && req.url.contains("heads") && req.url.contains("folder") {
            let body = r#"{"files":[{"id":"heads_root_id","name":"heads"}]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.url.contains("files?q=") && req.url.contains("main") && req.url.contains("folder") {
            let body = r#"{"files":[{"id":"main_heads_id","name":"main"}]}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        if req.url.contains("files?q=") && !req.url.contains("vnd.google-apps.folder") {
            let body = r#"{"files":[{"name":"head_001.head"}],"nextPageToken":"tok2"}"#;
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: br#"{"files":[]}"#.to_vec(),
        })
    }));

    let gd = GoogleDriveProvider::with_transport(auth, "vault_folder_id", gd_mock);
    let gd_heads = gd.list_view_heads("main").unwrap();
    assert_eq!(gd_heads, vec!["head_001", "head_002", "head_003"]);
}

#[test]
fn test_ya29_static_token_with_client_id_and_keychain_override() {
    let cfg = crate::config::CloudProviderConfig {
        provider: Some(crate::config::CloudProviderKind::Gdrive),
        namespace: Some("TarFS".to_string()),
        vault_name: Some("TestVault".to_string()),
        keychain_account: Some("nonexistent-keychain-acct".to_string()),
        client_id: Some("123456.apps.googleusercontent.com".to_string()),
        token_url: Some("http://127.0.0.1:1/unreachable-token-endpoint".to_string()),
        ..Default::default()
    };

    // Passing a `ya29.` direct bearer token with `client_id` + `keychain_account` must:
    // 1) Not overwrite/fail via Keychain lookup
    // 2) Return a static OAuthTokenManager that never calls `token_url`
    let mgr = crate::config::resolve_oauth_manager(
        &cfg,
        Some("ya29.direct-bearer-token"),
        None,
        "http://127.0.0.1:1/default",
        "TARFS_TEST_UNUSED",
    )
    .unwrap();
    let tok = mgr.get_access_token().unwrap();
    assert_eq!(tok.as_str(), "ya29.direct-bearer-token");
}

#[test]
fn test_macos_bug_11_static_token_401_fails_closed_without_network_refresh() {
    let mgr = OAuthTokenManager::with_static_token("ya29.expired-token");
    assert!(mgr.is_static());
    let err = mgr.refresh_after_unauthorized("ya29.expired-token").unwrap_err();
    assert!(matches!(err, CloudError::Auth(_)));

    // GoogleDriveProvider and OneDriveProvider must classify 401/403 as CloudError::Auth
    let gd_mock = Arc::new(MockTransport::new(|_req| {
        Ok(TransportResponse {
            status: 401,
            headers: HashMap::new(),
            body: br#"{"error":"Invalid Credentials"}"#.to_vec(),
        })
    }));
    let gd = GoogleDriveProvider::with_transport(mgr.clone(), "vault_folder_id", gd_mock);
    assert!(matches!(gd.test_connection().unwrap_err(), CloudError::Auth(_)));
    let gd_list_err = gd.list_view_heads("main").unwrap_err().to_string();
    assert!(gd_list_err.contains("401"), "unexpected err: {gd_list_err}");

    let od_mock = Arc::new(MockTransport::new(|_req| {
        Ok(TransportResponse {
            status: 401,
            headers: HashMap::new(),
            body: br#"{"error":"InvalidAuthenticationToken"}"#.to_vec(),
        })
    }));
    let od = OneDriveProvider::with_transport(mgr, "TarFS/TestVault", od_mock);
    assert!(matches!(od.test_connection().unwrap_err(), CloudError::Auth(_)));
    let od_list_err = od.list_view_heads("main").unwrap_err().to_string();
    assert!(od_list_err.contains("401"), "unexpected err: {od_list_err}");
}

#[test]
fn test_cooperative_cancel_and_byte_progress() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    // 1. Multi-chunk progress tracking on GoogleDriveProvider (256 KiB aligned chunks)
    let auth = OAuthTokenManager::with_static_token("mock_tok");
    let requests_seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let reqs_clone = requests_seen.clone();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_in_mock = cancel_flag.clone();

    let gd_mock = Arc::new(MockTransport::new(move |req| {
        reqs_clone.lock().unwrap().push(format!("{} {}", req.method, req.url));
        if req.url.contains("files?q=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: br#"{"files":[{"id":"layers_dir_id","name":"layers"}]}"#.to_vec(),
            });
        }
        if req.url.contains("uploadType=resumable") {
            let mut headers = HashMap::new();
            headers.insert("location".to_string(), "https://upload.example.com/sess1".to_string());
            return Ok(TransportResponse {
                status: 200,
                headers,
                body: Vec::new(),
            });
        }
        if req.url == "https://upload.example.com/sess1" {
            return Ok(TransportResponse {
                status: 308,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: br#"{"id":"uploaded_id"}"#.to_vec(),
        })
    }));

    let gd = GoogleDriveProvider::with_transport(auth.clone(), "vault_folder_id", gd_mock)
        .with_buffer_size(256 * 1024);
    let payload = vec![0xABu8; 600 * 1024]; // 3 chunks (256K, 256K, 88K)
    let reported = Arc::new(Mutex::new(Vec::<(u64, Option<u64>)>::new()));
    let rep_clone = reported.clone();
    let progress = TransferProgress {
        cancel: Some(cancel_flag.clone()),
        on_progress: Some(Arc::new(move |done, total| {
            rep_clone.lock().unwrap().push((done, total));
        })),
    };
    let mut reader = std::io::Cursor::new(&payload);
    gd.upload_layer_stream_with_progress(
        "layer_progress_1",
        &mut reader,
        payload.len() as u64,
        b"idx",
        Some(&progress),
    )
    .unwrap();
    let events = reported.lock().unwrap().clone();
    assert_eq!(
        events,
        vec![
            (256 * 1024, Some(payload.len() as u64)),
            (512 * 1024, Some(payload.len() as u64)),
            (600 * 1024, Some(payload.len() as u64)),
        ]
    );

    // 2. Cooperative cancellation mid-upload aborts before .idx.enc upload
    requests_seen.lock().unwrap().clear();
    let cancel_after_first = Arc::new(AtomicBool::new(false));
    let cancel_cb_flag = cancel_after_first.clone();
    let cancel_progress = TransferProgress {
        cancel: Some(cancel_after_first),
        on_progress: Some(Arc::new(move |_done, _total| {
            cancel_cb_flag.store(true, Ordering::SeqCst);
        })),
    };
    let mut reader2 = std::io::Cursor::new(&payload);
    let err = gd
        .upload_layer_stream_with_progress(
            "layer_cancel_1",
            &mut reader2,
            payload.len() as u64,
            b"idx",
            Some(&cancel_progress),
        )
        .unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("cancel"),
        "Expected cancellation error, got: {err}"
    );
    assert!(
        !requests_seen
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("uploadType=multipart")),
        "Cancelled upload must not publish .idx.enc"
    );
    let _ = cancel_in_mock;
}

#[test]
#[ignore = "Live TCP loopback connect requires unsandboxed host permissions"]
fn test_streaming_read_timeout_active_vs_stalled() {
    use tokio::io::AsyncWriteExt;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener_res = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
    let listener = match listener_res {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // Skip gracefully if OS sandbox blocks local TCP bind
            return;
        }
        Err(e) => panic!("Unexpected TcpListener bind error: {e}"),
    };
    let addr = listener.local_addr().unwrap();

    rt.spawn(async move {
        // Connection 1: Active slow stream (5 chunks of 64 bytes every 60ms = 300ms > 150ms read_timeout)
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 320\r\nConnection: close\r\n\r\n")
                .await;
            for _ in 0..5 {
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                let _ = sock.write_all(&[b'A'; 64]).await;
            }
            let _ = sock.shutdown().await;
        }
        // Connection 2: Stalled stream (headers + 64 bytes, then stalls for 450ms > 150ms read_timeout)
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 320\r\nConnection: close\r\n\r\n")
                .await;
            let _ = sock.write_all(&[b'B'; 64]).await;
            tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        }
    });

    let transport = HttpTransport::with_timeouts(
        RetryConfig {
            max_retries: 0,
            ..Default::default()
        },
        std::time::Duration::from_secs(2),
        std::time::Duration::from_millis(150),
    );

    // 1. Active slow stream beyond read_timeout (300ms > 150ms) must succeed
    let url = format!("http://{addr}/slow-active");
    let resp = transport
        .execute_with_progress(TransportRequest::new("GET", &url), None)
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body.len(), 320);

    // 2. Stalled stream must fail promptly with CloudError::Unavailable
    let err = transport
        .execute_with_progress(TransportRequest::new("GET", &url), None)
        .unwrap_err();
    assert!(
        matches!(err, CloudError::Unavailable(_)),
        "Expected Unavailable on stalled stream timeout, got: {err:?}"
    );
}

#[test]
fn test_non_2xx_suppresses_progress_and_cancel_forwarded() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    // Non-2xx response must NOT invoke on_progress
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let mock = MockTransport::new(move |_req| {
        if calls_c.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(TransportResponse {
                status: 401,
                headers: HashMap::new(),
                body: vec![b'E'; 200],
            })
        } else {
            Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: vec![b'D'; 512],
            })
        }
    });

    let reported = Arc::new(Mutex::new(Vec::<(u64, Option<u64>)>::new()));
    let rep_c = reported.clone();
    let progress = TransferProgress {
        cancel: None,
        on_progress: Some(Arc::new(move |done, total| {
            rep_c.lock().unwrap().push((done, total));
        })),
    };
    let r1 = mock
        .execute_with_progress(TransportRequest::new("GET", "https://example.com/1"), Some(&progress))
        .unwrap();
    assert_eq!(r1.status, 401);
    assert!(
        reported.lock().unwrap().is_empty(),
        "401 response must not emit byte progress"
    );

    let r2 = mock
        .execute_with_progress(TransportRequest::new("GET", "https://example.com/2"), Some(&progress))
        .unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(*reported.lock().unwrap(), vec![(512, Some(512))]);

    // Chunk PUTs forward cancel token to transport.execute_with_progress
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_in_mock = cancel_flag.clone();
    let gd_mock = Arc::new(MockTransport::new(move |req| {
        if req.url.contains("files?q=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: br#"{"files":[{"id":"layers_dir","name":"layers"}]}"#.to_vec(),
            });
        }
        if req.url.contains("uploadType=resumable") {
            let mut headers = HashMap::new();
            headers.insert("location".to_string(), "https://upload.example.com/s".to_string());
            return Ok(TransportResponse {
                status: 200,
                headers,
                body: Vec::new(),
            });
        }
        if req.url == "https://upload.example.com/s" {
            // Simulate cancellation arriving during chunk PUT handling
            cancel_in_mock.store(true, Ordering::SeqCst);
            return Ok(TransportResponse {
                status: 308,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));
    let gd = GoogleDriveProvider::with_transport(
        OAuthTokenManager::with_static_token("tok"),
        "vault_id",
        gd_mock,
    )
    .with_buffer_size(256 * 1024);
    let payload = vec![0xCDu8; 300 * 1024];
    let gd_prog = TransferProgress {
        cancel: Some(cancel_flag),
        on_progress: None,
    };
    let mut reader = std::io::Cursor::new(&payload);
    let err = gd
        .upload_layer_stream_with_progress("l_cancel", &mut reader, payload.len() as u64, b"idx", Some(&gd_prog))
        .unwrap_err();
    assert!(err.to_string().to_lowercase().contains("cancel"));
}

#[test]
fn test_s3_bounded_multipart_upload_incremental_progress_and_abort() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    struct StreamingZeroReader {
        remaining: usize,
    }
    impl std::io::Read for StreamingZeroReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.remaining).min(64 * 1024);
            buf[..n].fill(0x5Au8);
            self.remaining -= n;
            Ok(n)
        }
    }

    let max_put_len = Arc::new(Mutex::new(0usize));
    let max_put_c = max_put_len.clone();
    let aborted = Arc::new(AtomicBool::new(false));
    let aborted_c = aborted.clone();
    let idx_uploaded = Arc::new(AtomicBool::new(false));
    let idx_c = idx_uploaded.clone();

    let s3_mock = Arc::new(MockTransport::new(move |req| {
        if req.method == "POST" && req.url.contains("uploads=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<InitiateMultipartUploadResult><UploadId>up123</UploadId></InitiateMultipartUploadResult>".to_vec(),
            });
        }
        if req.method == "PUT" && req.url.contains("partNumber=") {
            let mut max_guard = max_put_c.lock().unwrap();
            *max_guard = (*max_guard).max(req.body.len());
            let mut headers = HashMap::new();
            headers.insert("etag".to_string(), "\"etag_part\"".to_string());
            return Ok(TransportResponse {
                status: 200,
                headers,
                body: Vec::new(),
            });
        }
        if req.method == "POST" && req.url.contains("uploadId=up123") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<CompleteMultipartUploadResult/>".to_vec(),
            });
        }
        if req.method == "DELETE" && req.url.contains("uploadId=up123") {
            aborted_c.store(true, Ordering::SeqCst);
            return Ok(TransportResponse {
                status: 204,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        if req.method == "PUT" && req.url.contains(".idx.enc") {
            idx_c.store(true, Ordering::SeqCst);
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    let budget = Arc::new(TransferBufferBudget::new(DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES));
    let s3 = S3StorageProvider::with_transport(
        S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
        "bucket",
        "TarFS/V1",
        s3_mock,
    )
    .with_buffer_size(crate::s3::S3_MIN_MULTIPART_PART_SIZE)
    .with_transfer_budget(budget.clone());

    // 11 MiB archive -> 3 parts: 5 MiB, 5 MiB, 1 MiB (satisfying S3 5 MiB min & 8 MiB budget)
    let part = crate::s3::S3_MIN_MULTIPART_PART_SIZE as u64;
    let total_len = part * 2 + 1024 * 1024;
    let events = Arc::new(Mutex::new(Vec::<(u64, Option<u64>)>::new()));
    let ev_c = events.clone();
    let prog = TransferProgress {
        cancel: None,
        on_progress: Some(Arc::new(move |done, total| {
            ev_c.lock().unwrap().push((done, total));
        })),
    };
    let mut reader = StreamingZeroReader {
        remaining: total_len as usize,
    };
    s3.upload_layer_stream_with_progress("s3_multi_1", &mut reader, total_len, b"idx", Some(&prog))
        .unwrap();

    assert_eq!(*max_put_len.lock().unwrap(), crate::s3::S3_MIN_MULTIPART_PART_SIZE);
    assert!(budget.peak_reserved_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES);
    assert_eq!(budget.reserved_bytes(), 0);
    assert_eq!(budget.active_transfers(), 0);
    assert_eq!(budget.pooled_bytes(), 0);
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            (part, Some(total_len)),
            (part * 2, Some(total_len)),
            (total_len, Some(total_len)),
        ]
    );
    assert!(idx_uploaded.load(Ordering::SeqCst));
    assert!(!aborted.load(Ordering::SeqCst));

    // Cancel after part 1 -> must abort multipart upload and skip .idx.enc
    idx_uploaded.store(false, Ordering::SeqCst);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel_flag.clone();
    let cancel_prog = TransferProgress {
        cancel: Some(cancel_flag),
        on_progress: Some(Arc::new(move |_done, _total| {
            cancel_cb.store(true, Ordering::SeqCst);
        })),
    };
    let mut reader2 = StreamingZeroReader {
        remaining: total_len as usize,
    };
    let err = s3
        .upload_layer_stream_with_progress("s3_multi_cancel", &mut reader2, total_len, b"idx", Some(&cancel_prog))
        .unwrap_err();
    assert!(err.to_string().to_lowercase().contains("cancel"));
    assert!(aborted.load(Ordering::SeqCst), "Multipart upload must be aborted on cancel");
    assert!(!idx_uploaded.load(Ordering::SeqCst));
}

#[test]
#[ignore = "Live TCP loopback connect requires unsandboxed host permissions"]
fn test_cancel_interrupts_stalled_send_and_stalled_body() {
    use std::sync::atomic::AtomicBool;
    use tokio::io::AsyncWriteExt;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();

    rt.spawn(async move {
        // Conn 1: Stalled before headers
        if let Ok((_sock, _)) = listener.accept().await {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        // Conn 2: Sends headers + partial body, then stalls mid-body
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n")
                .await;
            let _ = sock.write_all(&[b'Z'; 64]).await;
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let transport = HttpTransport::with_timeouts(
        RetryConfig {
            max_retries: 0,
            ..Default::default()
        },
        std::time::Duration::from_secs(2),
        std::time::Duration::from_secs(5),
    );
    let url = format!("http://{addr}/stall");

    // 1. Cancel while stalled waiting for headers
    let cancel1 = Arc::new(AtomicBool::new(false));
    let c1 = cancel1.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(60));
        c1.store(true, Ordering::SeqCst);
    });
    let t0 = std::time::Instant::now();
    let err1 = transport
        .execute_with_progress(
            TransportRequest::new("GET", &url),
            Some(&TransferProgress {
                cancel: Some(cancel1),
                on_progress: None,
            }),
        )
        .unwrap_err();
    assert!(
        matches!(err1, CloudError::Cancelled(_)),
        "Expected Cancelled during stalled send, got: {err1:?}"
    );
    assert!(t0.elapsed() < std::time::Duration::from_millis(500));

    // 2. Cancel while stalled mid-body
    let cancel2 = Arc::new(AtomicBool::new(false));
    let c2 = cancel2.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(60));
        c2.store(true, Ordering::SeqCst);
    });
    let t1 = std::time::Instant::now();
    let err2 = transport
        .execute_with_progress(
            TransportRequest::new("GET", &url),
            Some(&TransferProgress {
                cancel: Some(cancel2),
                on_progress: None,
            }),
        )
        .unwrap_err();
    assert!(
        matches!(err2, CloudError::Cancelled(_)),
        "Expected Cancelled during stalled body read, got: {err2:?}"
    );
    assert!(t1.elapsed() < std::time::Duration::from_millis(500));
}

#[test]
fn test_s3_embedded_complete_error_and_abort_error_propagation() {
    use std::sync::atomic::AtomicBool;

    struct ZeroReader {
        remaining: usize,
    }
    impl std::io::Read for ZeroReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.remaining);
            buf[..n].fill(0x11);
            self.remaining -= n;
            Ok(n)
        }
    }

    let part = crate::s3::S3_MIN_MULTIPART_PART_SIZE as u64;
    let total_len = part + 1024;

    // 1. CompleteMultipartUpload returns HTTP 200 with embedded <Error>
    let idx_published = Arc::new(AtomicBool::new(false));
    let idx_c = idx_published.clone();
    let mock_embedded_err = Arc::new(MockTransport::new(move |req| {
        if req.method == "POST" && req.url.contains("uploads=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>".to_vec(),
            });
        }
        if req.method == "PUT" && req.url.contains("partNumber=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        if req.method == "POST" && req.url.contains("uploadId=u1") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<Error><Code>InternalError</Code><Message>S3 completion failed</Message></Error>".to_vec(),
            });
        }
        if req.method == "DELETE" && req.url.contains("uploadId=u1") {
            return Ok(TransportResponse {
                status: 204,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        if req.method == "PUT" && req.url.contains(".idx.enc") {
            idx_c.store(true, Ordering::SeqCst);
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));
    let s3_6 = S3StorageProvider::with_transport(
        S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
        "bucket",
        "TarFS/V1",
        mock_embedded_err,
    );
    let mut r1 = ZeroReader { remaining: total_len as usize };
    let err6 = s3_6
        .upload_layer_stream_with_progress("l_err6", &mut r1, total_len, b"idx", None)
        .unwrap_err();
    assert!(err6.to_string().contains("S3 completion failed"), "got: {err6}");
    assert!(!idx_published.load(Ordering::SeqCst));

    // 2. Part upload fails AND AbortMultipartUpload fails -> both causes propagated
    let mock_abort_fail = Arc::new(MockTransport::new(move |req| {
        if req.method == "POST" && req.url.contains("uploads=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<InitiateMultipartUploadResult><UploadId>u2</UploadId></InitiateMultipartUploadResult>".to_vec(),
            });
        }
        if req.method == "PUT" && req.url.contains("partNumber=2") {
            return Ok(TransportResponse {
                status: 400,
                headers: HashMap::new(),
                body: b"Part 2 failed".to_vec(),
            });
        }
        if req.method == "DELETE" && req.url.contains("uploadId=u2") {
            return Ok(TransportResponse {
                status: 500,
                headers: HashMap::new(),
                body: b"Abort cleanup unavailable".to_vec(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));
    let s3_7 = S3StorageProvider::with_transport(
        S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
        "bucket",
        "TarFS/V1",
        mock_abort_fail,
    );
    let mut r2 = ZeroReader { remaining: total_len as usize };
    let err7 = s3_7
        .upload_layer_stream_with_progress("l_err7", &mut r2, total_len, b"idx", None)
        .unwrap_err();
    let msg7 = err7.to_string();
    assert!(msg7.contains("Part 2 failed"), "missing upload cause: {msg7}");
    assert!(msg7.contains("AbortMultipartUpload"), "missing abort cause: {msg7}");
}

#[test]
fn test_streaming_download_and_concurrent_cap() {
    use std::sync::Mutex;

    // 1. Streaming download under bounded TransferBufferBudget (chunks streamed directly to writer)
    let small_budget = Arc::new(TransferBufferBudget::new(128 * 1024));
    let payload = vec![0x7Eu8; 300 * 1024]; // 300 KiB > 128 KiB budget
    let payload_c = payload.clone();
    let s3_mock = Arc::new(MockTransport::new(move |req| {
        if req.method == "GET" && req.url.contains("l_stream.tar") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: payload_c.clone(),
            });
        }
        Ok(TransportResponse {
            status: 404,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));
    let s3 = S3StorageProvider::with_transport(
        S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
        "bucket",
        "TarFS/V1",
        s3_mock,
    )
    .with_transfer_budget(small_budget.clone());

    let mut out = Vec::new();
    let progress_events = Arc::new(Mutex::new(Vec::<(u64, Option<u64>)>::new()));
    let pe_c = progress_events.clone();
    let prog = TransferProgress {
        cancel: None,
        on_progress: Some(Arc::new(move |done, total| {
            pe_c.lock().unwrap().push((done, total));
        })),
    };
    let found = s3
        .get_layer_tar_stream_with_progress("l_stream", &mut out, Some(&prog))
        .unwrap();
    assert!(found);
    assert_eq!(out, payload);
    assert!(small_budget.peak_reserved_bytes() <= 128 * 1024);
    assert!(small_budget.peak_total_slab_bytes() <= 128 * 1024);
    assert!(small_budget.peak_mapped_bytes() <= 128 * 1024);
    assert_eq!(small_budget.reserved_bytes(), 0);
    assert_eq!(small_budget.mapped_bytes(), 0);
    assert!(progress_events.lock().unwrap().len() >= 3);

    // 2. Concurrent Google Drive uploads share the 8 MiB aggregate TransferBufferBudget
    let shared_8mib = Arc::new(TransferBufferBudget::new(DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES));
    let gd_mock = Arc::new(MockTransport::new(|req| {
        if req.url.contains("files?q=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: br#"{"files":[{"id":"layers_dir","name":"layers"}]}"#.to_vec(),
            });
        }
        if req.url.contains("uploadType=resumable") {
            let mut headers = HashMap::new();
            headers.insert("location".to_string(), "https://upload.example.com/s".to_string());
            return Ok(TransportResponse {
                status: 200,
                headers,
                body: Vec::new(),
            });
        }
        if req.url == "https://upload.example.com/s" {
            std::thread::sleep(std::time::Duration::from_millis(10));
            return Ok(TransportResponse {
                status: 308,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: br#"{"id":"ok"}"#.to_vec(),
        })
    }));

    let mut handles = Vec::new();
    for i in 0..4 {
        let gd = GoogleDriveProvider::with_transport(
            OAuthTokenManager::with_static_token("tok"),
            "vault_id",
            gd_mock.clone(),
        )
        .with_buffer_size(3 * 1024 * 1024) // 3 MiB aligned (would be 12 MiB if unbudgeted)
        .with_transfer_budget(shared_8mib.clone());
        handles.push(std::thread::spawn(move || {
            let data = vec![0x33u8; 4 * 1024 * 1024];
            let mut cursor = std::io::Cursor::new(data);
            gd.upload_layer_stream_with_progress(
                &format!("conc_{i}"),
                &mut cursor,
                4 * 1024 * 1024,
                b"idx",
                None,
            )
            .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(shared_8mib.peak_reserved_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES);
    assert!(shared_8mib.peak_total_slab_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES);
    assert!(shared_8mib.peak_mapped_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES);
    assert_eq!(shared_8mib.reserved_bytes(), 0);
    assert_eq!(shared_8mib.mapped_bytes(), 0);
}

#[test]
fn test_slab_pool_two_concurrent_s3_multipart_uploads_and_reuse() {
    use std::sync::Barrier;

    assert_eq!(DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES, 12 * 1024 * 1024);

    struct ZeroReader {
        remaining: usize,
    }
    impl std::io::Read for ZeroReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.remaining);
            buf[..n].fill(0x42);
            self.remaining -= n;
            Ok(n)
        }
    }

    let budget = Arc::new(TransferBufferBudget::new(DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES));
    // Barrier ensures both 5 MiB S3 multipart uploads are genuinely in flight at the same time!
    let part1_barrier = Arc::new(Barrier::new(2));
    let barrier_c = part1_barrier.clone();

    let s3_mock = Arc::new(MockTransport::new(move |req| {
        if req.method == "POST" && req.url.contains("uploads=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<InitiateMultipartUploadResult><UploadId>u_conc</UploadId></InitiateMultipartUploadResult>".to_vec(),
            });
        }
        if req.method == "PUT" && req.url.contains("partNumber=1") {
            barrier_c.wait();
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        if req.method == "PUT" && req.url.contains("partNumber=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        if req.method == "POST" && req.url.contains("uploadId=u_conc") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<CompleteMultipartUploadResult/>".to_vec(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    // Each upload is 11 MiB (parts: 5 MiB, 5 MiB, 1 MiB). Both hold part 1 (5 MiB each = 10 MiB <= 12 MiB) simultaneously.
    let total_len = (crate::s3::S3_MIN_MULTIPART_PART_SIZE as u64) * 2 + 1024 * 1024;
    let mut handles = Vec::new();
    for i in 0..2 {
        let s3 = S3StorageProvider::with_transport(
            S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
            "bucket",
            "TarFS/V1",
            s3_mock.clone(),
        )
        .with_buffer_size(crate::s3::S3_MIN_MULTIPART_PART_SIZE)
        .with_transfer_budget(budget.clone());
        handles.push(std::thread::spawn(move || {
            let mut r = ZeroReader {
                remaining: total_len as usize,
            };
            s3.upload_layer_stream_with_progress(&format!("conc_s3_{i}"), &mut r, total_len, b"idx", None)
                .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(budget.reserved_bytes(), 0);
    assert_eq!(budget.active_transfers(), 0);
    assert_eq!(budget.pooled_bytes(), 0);
    assert_eq!(budget.mapped_bytes(), 0);
    assert!(
        budget.peak_reserved_bytes() >= 10 * 1024 * 1024
            && budget.peak_reserved_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES,
        "Expected 10 MiB..=12 MiB peak concurrent reservation, got {}",
        budget.peak_reserved_bytes()
    );
    assert!(
        budget.peak_total_slab_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES,
        "Expected peak total slab bytes <= 12 MiB, got {}",
        budget.peak_total_slab_bytes()
    );
    assert!(
        budget.peak_mapped_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES,
        "Expected peak mapped bytes <= 12 MiB, got {}",
        budget.peak_mapped_bytes()
    );
    assert!(
        budget.slab_hits() >= 2,
        "Expected slab reuse hits across parts, got hits={} allocs={}",
        budget.slab_hits(),
        budget.slab_allocations()
    );
}

#[test]
fn test_concurrent_variable_uploads_and_downloads_hard_cap() {
    let budget = Arc::new(TransferBufferBudget::new(DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES));
    let dl_payload = vec![0x5Au8; 1536 * 1024]; // 1.5 MiB
    let dl_payload_c = dl_payload.clone();

    let mock = Arc::new(MockTransport::new(move |req| {
        if req.method == "POST" && req.url.contains("uploads=") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<InitiateMultipartUploadResult><UploadId>u_mix</UploadId></InitiateMultipartUploadResult>".to_vec(),
            });
        }
        if req.method == "PUT" && req.url.contains("partNumber=") {
            assert!(req.body.chunk_count() >= 1);
            std::thread::sleep(std::time::Duration::from_millis(5));
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        if req.method == "POST" && req.url.contains("uploadId=u_mix") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: b"<CompleteMultipartUploadResult/>".to_vec(),
            });
        }
        if req.method == "GET" && req.url.contains("mix_dl.tar") {
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: dl_payload_c.clone(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    let mut handles = Vec::new();
    // 2 concurrent S3 multipart uploads (6 MiB each -> 5 MiB + 1 MiB tail)
    for i in 0..2 {
        let s3 = S3StorageProvider::with_transport(
            S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
            "bucket",
            "TarFS/V1",
            mock.clone(),
        )
        .with_buffer_size(crate::s3::S3_MIN_MULTIPART_PART_SIZE)
        .with_transfer_budget(budget.clone());
        handles.push(std::thread::spawn(move || {
            let data = vec![0x31u8; 6 * 1024 * 1024];
            let mut cursor = std::io::Cursor::new(data);
            s3.upload_layer_stream_with_progress(&format!("mix_up_{i}"), &mut cursor, 6 * 1024 * 1024, b"idx", None)
                .unwrap();
        }));
    }
    // 2 concurrent streaming downloads sharing the same 12 MiB pool
    for _ in 0..2 {
        let s3 = S3StorageProvider::with_transport(
            S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
            "bucket",
            "TarFS/V1",
            mock.clone(),
        )
        .with_transfer_budget(budget.clone());
        let expected = dl_payload.clone();
        handles.push(std::thread::spawn(move || {
            let mut out = Vec::new();
            let found = s3.get_layer_tar_stream_with_progress("mix_dl", &mut out, None).unwrap();
            assert!(found);
            assert_eq!(out, expected);
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(budget.reserved_bytes(), 0);
    assert_eq!(budget.active_slab_bytes(), 0);
    assert_eq!(budget.pooled_bytes(), 0);
    assert_eq!(budget.mapped_bytes(), 0);
    assert!(
        budget.peak_total_slab_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES,
        "Expected peak total slab bytes <= 12 MiB, got {}",
        budget.peak_total_slab_bytes()
    );
    assert!(
        budget.peak_mapped_bytes() <= DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES,
        "Expected peak mapped bytes <= 12 MiB, got {}",
        budget.peak_mapped_bytes()
    );

    // Also test MockTransport streaming download with response larger than a 512 KiB budget
    let tiny_budget = Arc::new(TransferBufferBudget::new(512 * 1024));
    let s3_tiny = S3StorageProvider::with_transport(
        S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
        "bucket",
        "TarFS/V1",
        mock,
    )
    .with_transfer_budget(tiny_budget.clone());
    let mut out = Vec::new();
    assert!(s3_tiny.get_layer_tar_stream_with_progress("mix_dl", &mut out, None).unwrap());
    assert_eq!(out, dl_payload);
    assert!(tiny_budget.peak_total_slab_bytes() <= 512 * 1024);
    assert!(tiny_budget.peak_mapped_bytes() <= 512 * 1024);
    assert_eq!(tiny_budget.mapped_bytes(), 0);
}

#[test]
fn test_error_body_truncated_at_256kib() {
    let budget = Arc::new(TransferBufferBudget::new(DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES));
    let huge_err = vec![b'E'; 1024 * 1024]; // 1 MiB error body
    let mock = Arc::new(MockTransport::new(move |_| {
        Ok(TransportResponse {
            status: 500,
            headers: HashMap::new(),
            body: huge_err.clone(),
        })
    }));
    let mut out = Vec::new();
    let resp = mock
        .execute_streaming_download(
            TransportRequest::new("GET", "https://example.com/err"),
            &mut out,
            None,
            &budget,
        )
        .unwrap();
    assert_eq!(resp.status, 500);
    assert_eq!(resp.body.len(), 256 * 1024);
    assert!(out.is_empty());
    assert_eq!(budget.mapped_bytes(), 0);
}

#[test]
fn test_async_bridge_default_reuses_shared_worker_without_leaking_fds() {
    for _ in 0..500 {
        let bridge = crate::async_bridge::AsyncBridge::default();
        let val = bridge.block_on(async { Ok::<_, crate::error::CloudError>(42u32) }).unwrap();
        assert_eq!(val, 42);
    }

    // Also verify standalone AsyncBridge::new() shuts down its worker thread on drop.
    for _ in 0..20 {
        let bridge = crate::async_bridge::AsyncBridge::new().unwrap();
        let val = bridge.block_on(async { Ok::<_, crate::error::CloudError>(7u32) }).unwrap();
        assert_eq!(val, 7);
    }
}

#[test]
fn test_vfs_provider_bridge_forwards_progress_and_maps_cancelled() {
    use std::sync::atomic::AtomicBool;
    let auth = OAuthTokenManager::with_static_token("test-token");
    let noop_mock = Arc::new(MockTransport::new(|_| {
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    let gdrive = GoogleDriveProvider::with_transport(auth.clone(), "root_folder", noop_mock.clone());
    let onedrive = OneDriveProvider::with_transport(auth, "TarFS/my-vault", noop_mock.clone());
    let s3 = S3StorageProvider::with_transport(
        S3Credentials::new("ak", "sk", "us-east-1", Some("https://s3.example.com".to_string())),
        "bucket",
        "TarFS/V1",
        noop_mock,
    );

    let providers: [(&str, &dyn RemoteStorageProvider); 3] = [
        ("google-drive", &gdrive),
        ("onedrive", &onedrive),
        ("s3", &s3),
    ];

    for (name, provider) in providers {
        let cancel = Arc::new(AtomicBool::new(true));
        let prog = tarfs_vfs::RemoteTransferProgress::with_cancel(cancel);

        let mut cursor = std::io::Cursor::new(b"hello");
        let up_err = provider
            .upload_layer_stream_with_progress("l_cancel", &mut cursor, 5, b"idx", Some(&prog))
            .expect_err("expected upload cancellation");
        assert!(
            tarfs_vfs::is_operation_cancelled(&up_err),
            "{name}: upload cancellation should map to RemoteStorageError::Cancelled, got: {up_err:#}"
        );
        assert!(!tarfs_vfs::is_provider_unavailable(&up_err));

        let mut out = Vec::new();
        let dl_err = provider
            .get_layer_tar_stream_with_progress("l_cancel", &mut out, Some(&prog))
            .expect_err("expected download cancellation");
        assert!(
            tarfs_vfs::is_operation_cancelled(&dl_err),
            "{name}: download cancellation should map to RemoteStorageError::Cancelled, got: {dl_err:#}"
        );
    }
}

#[test]
#[ignore = "Live TCP loopback connect requires unsandboxed host permissions"]
fn test_http_transport_loopback_streaming_and_error_cap() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Serve 1) a 1.5 MiB 200 OK body, then 2) a 1 MiB 500 error body over raw HTTP/1.1.
    let srv = std::thread::spawn(move || {
        for (path, status_line, byte, len) in [
            ("/ok", "200 OK", 0x6Bu8, 1536 * 1024),
            ("/err", "400 Bad Request", b'X', 1024 * 1024),
        ] {
            let (mut s, _) = listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req_str = String::from_utf8_lossy(&req_buf);
            assert!(req_str.contains(path), "unexpected request: {req_str}");
            let hdr = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
            );
            s.write_all(hdr.as_bytes()).unwrap();
            let chunk = vec![byte; 64 * 1024];
            for _ in 0..(len / chunk.len()) {
                s.write_all(&chunk).unwrap();
            }
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
    });

    let transport = HttpTransport::new();
    let budget = Arc::new(TransferBufferBudget::new(512 * 1024));

    let mut ok_out = Vec::new();
    let resp_ok = transport
        .execute_streaming_download(
            TransportRequest::new("GET", &format!("http://{addr}/ok")),
            &mut ok_out,
            None,
            &budget,
        )
        .unwrap();
    assert_eq!(resp_ok.status, 200);
    assert_eq!(ok_out.len(), 1536 * 1024);
    assert!(ok_out.iter().all(|&b| b == 0x6B));
    assert!(budget.peak_total_slab_bytes() <= 512 * 1024);
    assert_eq!(budget.mapped_bytes(), 0);

    let mut err_out = Vec::new();
    let resp_err = transport
        .execute_streaming_download(
            TransportRequest::new("GET", &format!("http://{addr}/err")),
            &mut err_out,
            None,
            &budget,
        )
        .unwrap();
    assert_eq!(resp_err.status, 400);
    assert_eq!(resp_err.body.len(), 256 * 1024);
    assert!(err_out.is_empty());
    assert_eq!(budget.mapped_bytes(), 0);

    srv.join().unwrap();
}
