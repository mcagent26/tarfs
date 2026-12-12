//! Unit and integration tests for `tarfsd` REST API endpoints, singleton locks, multi-vault lifecycle, and Web UI.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use std::sync::Arc;
use tarfsd::{build_router, DaemonSingletonLock, DaemonState};
use tower::ServiceExt;

/// Root bypasses POSIX permission checks, so tests that rely on chmod to inject
/// failures cannot observe them. Such tests skip when running as root.
fn running_as_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[tokio::test]
async fn test_rest_api_full_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mount_main");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "rest-api-password",
        "enroll_apple_passwords": false,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mount_body = serde_json::json!({
        "mount_point": mount_dir.to_string_lossy(),
        "local_only": true,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    std::fs::write(mount_dir.join("hello.txt"), b"Hello via REST Mount!").unwrap();

    let snap_body = serde_json::json!({ "message": "REST snapshot 1" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(snap_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let clone_body = serde_json::json!({
        "source_view": "main",
        "new_view": "laptop",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/clone")
                .header("content-type", "application/json")
                .body(Body::from(clone_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_duplicate_mount_rejection_and_unmount_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mount_main");
    let mount_dir_alt = tmp.path().join("mount_alt");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // 1. Initialize vault
    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "test-password",
        "enroll_apple_passwords": false,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Clone a second view
    let clone_body = serde_json::json!({
        "source_view": "main",
        "new_view": "laptop",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/clone")
                .header("content-type", "application/json")
                .body(Body::from(clone_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Mount view `main`
    let mount_body = serde_json::json!({
        "mount_point": mount_dir.to_string_lossy(),
        "local_only": true,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Duplicate mount attempt for the same view `main` must be REJECTED (400)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 5. Attempting to mount another view (`laptop`) to the SAME in-use mount point must be REJECTED (400)
    let mount_laptop_same_dir = serde_json::json!({
        "mount_point": mount_dir.to_string_lossy(),
        "local_only": true,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/laptop/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_laptop_same_dir.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 6. Unmount `main`
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/unmount")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 7. Unmounting an unmounted view returns 400
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/unmount")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 8. Now `main` can be re-mounted cleanly
    let mount_main_alt = serde_json::json!({
        "mount_point": mount_dir_alt.to_string_lossy(),
        "local_only": true,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_main_alt.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[test]
fn test_daemon_singleton_lock_and_collision() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");

    // 1. Acquire singleton lock in custom runtime dir
    let lock1 = DaemonSingletonLock::acquire(Some(&runtime_dir)).unwrap();
    assert!(lock1.lock_path.exists());

    // 2. Second daemon in the same scope fails immediately
    let lock2_err = DaemonSingletonLock::acquire(Some(&runtime_dir));
    assert!(lock2_err.is_err());
    let err_msg = lock2_err.err().unwrap().to_string();
    assert!(
        err_msg.contains("Another tarfsd daemon is already running"),
        "Unexpected error: {err_msg}"
    );

    // 3. Drop first lock, second acquisition now succeeds
    drop(lock1);
    let lock3 = DaemonSingletonLock::acquire(Some(&runtime_dir)).unwrap();
    assert!(lock3.lock_path.exists());
}

#[tokio::test]
async fn test_multi_vault_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let v1_dir = tmp.path().join("v1");
    let c1_dir = tmp.path().join("c1");
    let m1_dir = tmp.path().join("m1");

    let v2_dir = tmp.path().join("v2");
    let c2_dir = tmp.path().join("c2");
    let _m2_dir = tmp.path().join("m2");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // Init Vault 1
    let init1 = serde_json::json!({
        "vault_dir": v1_dir.to_string_lossy(),
        "cache_dir": c1_dir.to_string_lossy(),
        "passphrase": "pass1",
        "enroll_apple_passwords": false,
    });
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init1.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp1.into_body(), usize::MAX).await.unwrap()
    ).unwrap();
    let vid1 = body1["data"]["vault_id"].as_str().unwrap().to_string();

    // Init Vault 2
    let init2 = serde_json::json!({
        "vault_dir": v2_dir.to_string_lossy(),
        "cache_dir": c2_dir.to_string_lossy(),
        "passphrase": "pass2",
        "enroll_apple_passwords": false,
    });
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init2.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp2.into_body(), usize::MAX).await.unwrap()
    ).unwrap();
    let vid2 = body2["data"]["vault_id"].as_str().unwrap().to_string();

    assert_ne!(vid1, vid2);

    // List all vaults
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/vaults")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(list_resp.into_body(), usize::MAX).await.unwrap()
    ).unwrap();
    let vaults_arr = list_body["data"].as_array().unwrap();
    assert_eq!(vaults_arr.len(), 2);

    // Mount view `main` on Vault 1
    let mount1 = serde_json::json!({
        "mount_point": m1_dir.to_string_lossy(),
        "local_only": true,
        "vault_id": vid1,
    });
    let mresp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount1.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp1.status(), StatusCode::OK);

    // Check status
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/status?vault_id={vid1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_retryable_unmount_on_persistent_failure() {
    if running_as_root() {
        eprintln!("skipping {}: root bypasses permission checks", module_path!());
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    let mount_dir = tmp.path().join("mount");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // Initialize vault with remote provider
    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "remote_dir": remote_dir.to_string_lossy(),
        "passphrase": "test-password",
        "enroll_apple_passwords": false,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Mount writable
    let mount_body = serde_json::json!({
        "mount_point": mount_dir.to_string_lossy(),
        "read_only": false,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // S5 Invariant: Inject failure into remote provider lease removal
    // In FilesystemRemoteStorageProvider, mounts are stored in <remote_dir>/mounts/main/<mount_id>.json.
    // Making <remote_dir>/mounts/main read-only causes remove_file to fail with EACCES!
    let mounts_dir = remote_dir.join("mounts").join("main");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&mounts_dir).unwrap().permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(&mounts_dir, perms).unwrap();
    }

    // Attempt unmount: must fail because provider cannot remove remote lease
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/unmount")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // CRITICAL VERIFICATION: The daemon MUST still own the mount entry in state.mounts!
    assert!(
        state.mounts.lock().unwrap().keys().any(|k| k.ends_with(":main")),
        "Daemon must retain mount entry owner on lease removal failure!"
    );

    // Restore permissions on remote mounts directory
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&mounts_dir).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mounts_dir, perms).unwrap();
    }

    // Retry unmount: must succeed now that provider lease removal can complete
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/unmount")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Now it must be cleanly removed from state.mounts
    assert!(
        !state.mounts.lock().unwrap().keys().any(|k| k.ends_with(":main")),
        "Mount entry must be removed once lease removal succeeds"
    );
}

#[tokio::test]
async fn test_path_traversal_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "test-password",
    });
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    // 1. Path traversal with ..
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/files?path=../etc/passwd")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. Absolute path
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/files?path=/etc/passwd")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_https_credential_enforcement() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    // 1. Daemon configured with allow_insecure_http: false, trust_forwarded_headers: false
    let state = Arc::new(DaemonState::new(tmp.path().join("run"), false));
    let app = build_router(state.clone());

    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "secret-passphrase",
    });

    // Plain HTTP without headers -> FORBIDDEN (403)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Spoofed X-Forwarded-Proto without trust_forwarded_headers -> FORBIDDEN (403)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .header("x-forwarded-proto", "https")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Over Unix domain socket transport -> OK (200)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .extension(tarfsd::TransportKind::Unix)
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Reverse-proxy configured with trust_forwarded_headers: true
    let proxy_state = Arc::new(DaemonState::new_with_forwarding(
        tmp.path().join("run2"),
        false,
        true,
    ));
    let proxy_app = build_router(proxy_state);

    let vault_dir2 = tmp.path().join("vault2");
    let cache_dir2 = tmp.path().join("cache2");
    let init_body2 = serde_json::json!({
        "vault_dir": vault_dir2.to_string_lossy(),
        "cache_dir": cache_dir2.to_string_lossy(),
        "passphrase": "secret-passphrase-2",
    });

    let resp = proxy_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .header("x-forwarded-proto", "https")
                .body(Body::from(init_body2.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_web_ui_dashboard_content() {
    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let html = String::from_utf8(bytes.to_vec()).unwrap();

    // Verify standards-compliant form attributes for Passwords.app & browser AutoFill
    assert!(html.contains("autocomplete=\"username\""));
    assert!(html.contains("autocomplete=\"current-password\""));
    assert!(html.contains("tarfs-vault-"));
    // Verify Keychain slot enrollment checkbox
    assert!(html.contains("Enroll local OS Keychain slot"));
    // Verify CoW Dirty Staging Inspector
    assert!(html.contains("CoW Dirty Staging Inspector"));
    // Verify Interactive 3-way merge conflict resolver
    assert!(html.contains(".tarfs/merge/"));
    // Verify DAG Layer History
    assert!(html.contains("DAG Layer History"));
    // Verify zero external assets (no external CDNs)
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
}

#[tokio::test]
#[ignore = "Live Unix socket connect requires unsandboxed host permissions"]
async fn test_unix_domain_socket_listener_lifecycle() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempfile::tempdir().unwrap();
    let socket_path = tmp.path().join("tarfsd.sock");
    let state = Arc::new(DaemonState::default());
    let app = build_router(state);

    // 1. Start Unix domain socket listener
    let mut server = tarfsd::start_unix_socket_server(socket_path.clone(), app.clone())
        .await
        .unwrap();

    // 2. Verify socket file exists and has owner-only permissions (0o600)
    assert!(socket_path.exists());
    let perms = std::fs::metadata(&socket_path).unwrap().permissions();
    let mode = perms.mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "Socket permissions {:#o} must be strictly 0o600",
        mode
    );

    // 3. Connect via UnixStream and send HTTP request
    let mut stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .unwrap();
    let req = b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    stream.write_all(req).await.unwrap();

    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "Expected 200 OK, got: {response}"
    );

    // 4. Clean shutdown removes socket file
    server.shutdown().await.unwrap();
    assert!(!socket_path.exists(), "Socket file must be unlinked on shutdown");

    // 5. Stale socket cleanup: pre-create stale socket without active listener
    std::fs::write(&socket_path, b"stale socket placeholder").unwrap();
    assert!(socket_path.exists());

    // Starting new server should detect stale socket, clean it up, and bind successfully
    let mut server2 = tarfsd::start_unix_socket_server(socket_path.clone(), app)
        .await
        .unwrap();
    assert!(socket_path.exists());
    server2.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_api_snapshot_fails_closed_on_reconciliation_failure() {
    if running_as_root() {
        eprintln!("skipping {}: root bypasses permission checks", module_path!());
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    use tarfs_mount::LocalMountHandle;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mount");
    std::fs::create_dir_all(&mount_dir).unwrap();

    let mgr = tarfs_vfs::VaultManager::init_vault(
        vault_dir,
        cache_dir,
        "test-pass",
        None,
    )
    .unwrap();
    let remote_dir = tmp.path().join("remote");
    mgr.set_remote_provider(Arc::new(tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir)));
    let view = mgr.open_view("main").unwrap();

    let state = Arc::new(DaemonState::default());
    state.add_vault(mgr.clone());

    let handle = LocalMountHandle::mount_with_options(
        view,
        mount_dir.clone(),
        false,
        None,
        None,
    )
    .unwrap();
    let mount_key = DaemonState::mount_key(&mgr.header.vault_id, "main");
    state
        .mounts
        .lock()
        .unwrap()
        .insert(mount_key, Arc::new(std::sync::Mutex::new(handle)));

    let app = build_router(state);

    // Inject unreadable file in mount directory to trigger reconciliation I/O error
    let bad_file = mount_dir.join("unreadable.txt");
    std::fs::write(&bad_file, b"content").unwrap();
    let mut perms = std::fs::metadata(&bad_file).unwrap().permissions();
    perms.set_mode(0o000);
    std::fs::set_permissions(&bad_file, perms).unwrap();

    let snap_body = serde_json::json!({
        "message": "Failing snapshot test",
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(snap_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    // Must fail closed (400 Bad Request) rather than reporting success
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Restore permissions for clean tempdir drop
    let mut perms = std::fs::metadata(&bad_file).unwrap().permissions();
    perms.set_mode(0o600);
    let _ = std::fs::set_permissions(&bad_file, perms);
}

#[tokio::test]
async fn test_daemon_singleton_lock_permissions_and_ownership() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");

    // Lock acquisition sets and enforces 0o700 directory permissions
    let lock = DaemonSingletonLock::acquire(Some(&runtime_dir)).unwrap();
    assert!(runtime_dir.exists());

    let meta = std::fs::metadata(&runtime_dir).unwrap();
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "Runtime dir mode must be strictly 0o700");

    drop(lock);
}

#[tokio::test]
async fn test_daemon_stream_mode_capabilities_check() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // 1. Init with stream_mode = true but NO remote provider -> must be rejected (400)
    let init_no_provider = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "test-password",
        "stream_mode": true,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_no_provider.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. Init with stream_mode = true WITH remote provider -> must succeed (200)
    let vault_dir2 = tmp.path().join("vault2");
    let cache_dir2 = tmp.path().join("cache2");
    let init_with_provider = serde_json::json!({
        "vault_dir": vault_dir2.to_string_lossy(),
        "cache_dir": cache_dir2.to_string_lossy(),
        "remote_dir": remote_dir.to_string_lossy(),
        "passphrase": "test-password",
        "stream_mode": true,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_with_provider.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Verify status endpoint reports stream_mode and remote provider presence
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(body["data"]["stream_mode"], true);
    assert_eq!(body["data"]["has_remote_provider"], true);
}

#[tokio::test]
async fn test_status_survives_poisoned_state_locks() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(DaemonState::new(tmp.path().join("run"), false));
    for poison in [0, 1] {
        let st = state.clone();
        let _ = std::thread::spawn(move || {
            if poison == 0 {
                let _g = st.mounts.lock().unwrap();
                panic!("poison mounts");
            } else {
                let _g = st.vaults.lock().unwrap();
                panic!("poison vaults");
            }
        })
        .join();
    }
    assert!(state.mounts.is_poisoned() && state.vaults.is_poisoned());
    let app = build_router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[test]
fn test_tls_self_signed_generation_persistence_and_permissions() {
    let tmp = tempfile::tempdir().unwrap();

    // Mismatched flags must fail
    let only_cert = tmp.path().join("c.pem");
    assert!(tarfsd::load_or_generate_tls_config(tmp.path(), Some(&only_cert), None).is_err());
    assert!(tarfsd::load_or_generate_tls_config(tmp.path(), None, Some(&only_cert)).is_err());

    // First call generates self-signed cert & key
    let (_cfg1, info1) = tarfsd::load_or_generate_tls_config(tmp.path(), None, None).unwrap();
    assert!(info1.self_signed);
    assert!(info1.cert_path.exists());
    assert!(info1.key_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&info1.key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "Private key must be owner-only (0o600)");
    }

    let cert_bytes_1 = std::fs::read(&info1.cert_path).unwrap();
    let key_bytes_1 = std::fs::read(&info1.key_path).unwrap();

    // Second call reuses existing cert & key
    let (_cfg2, info2) = tarfsd::load_or_generate_tls_config(tmp.path(), None, None).unwrap();
    assert!(info2.self_signed);
    assert_eq!(std::fs::read(&info2.cert_path).unwrap(), cert_bytes_1);
    assert_eq!(std::fs::read(&info2.key_path).unwrap(), key_bytes_1);
}

#[test]
fn test_tls_custom_cert_loading_and_malformed_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let (_cfg, gen_info) = tarfsd::load_or_generate_tls_config(tmp.path(), None, None).unwrap();

    // Custom cert/key loading succeeds and reports self_signed = false
    let (_custom_cfg, custom_info) = tarfsd::load_or_generate_tls_config(
        tmp.path(),
        Some(&gen_info.cert_path),
        Some(&gen_info.key_path),
    )
    .unwrap();
    assert!(!custom_info.self_signed);

    // Corrupt cert/key fails closed
    let bad_cert = tmp.path().join("bad_cert.pem");
    std::fs::write(&bad_cert, b"not a pem").unwrap();
    assert!(
        tarfsd::load_or_generate_tls_config(tmp.path(), Some(&bad_cert), Some(&gen_info.key_path))
            .is_err()
    );
}

#[tokio::test]
async fn test_native_https_stream_handshake_and_vault_init() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    // Daemon with allow_insecure_http = false, trust_forwarded_headers = false
    let state = Arc::new(DaemonState::new(runtime_dir.clone(), false));
    let app = build_router(state.clone());

    let (server_tls_cfg, info) =
        tarfsd::load_or_generate_tls_config(&runtime_dir, None, None).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls_cfg);

    // Build client trust store from the generated self-signed cert
    let cert_pem = std::fs::read(&info.cert_path).unwrap();
    let mut reader = std::io::BufReader::new(cert_pem.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    let mut root_store = rustls::RootCertStore::empty();
    for c in certs {
        root_store.add(c).unwrap();
    }
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        tarfsd::serve_tls_stream(server_stream, acceptor, app).await;
    });

    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls_client = connector.connect(server_name, client_stream).await.unwrap();

    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "native-https-passphrase",
    })
    .to_string();

    let raw_req = format!(
        "POST /api/v1/vaults/init HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        init_body.len(),
        init_body
    );
    tls_client.write_all(raw_req.as_bytes()).await.unwrap();
    tls_client.flush().await.unwrap();

    let mut resp_bytes = Vec::new();
    tls_client.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK"),
        "Expected 200 OK over native HTTPS, got: {resp_str}"
    );
    assert!(resp_str.contains("vault_id"), "Expected vault_id in response: {resp_str}");

    let _ = server_task.await;
}

#[cfg(unix)]
#[test]
fn test_load_or_generate_tls_config_rejects_widened_key_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    std::fs::create_dir_all(&runtime_dir).unwrap();

    // First call generates cert.pem and key.pem with 0o600 and tls_dir with 0o700
    let (_cfg, info) = tarfsd::load_or_generate_tls_config(&runtime_dir, None, None).unwrap();
    let tls_dir_mode = std::fs::metadata(runtime_dir.join("tls"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(tls_dir_mode, 0o700);
    let key_mode = std::fs::metadata(&info.key_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(key_mode, 0o600);

    // Reusing with valid 0o600 succeeds
    tarfsd::load_or_generate_tls_config(&runtime_dir, None, None).unwrap();

    // Widening key.pem to 0o644 must fail closed
    std::fs::set_permissions(&info.key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = tarfsd::load_or_generate_tls_config(&runtime_dir, None, None).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("0o600") || msg.contains("insecure mode"),
        "Expected permission rejection error, got: {msg}"
    );
}

#[tokio::test]
async fn test_cloud_routes_and_durability_verification() {
    use std::collections::HashMap;
    use tarfs_cloud::{MockTransport, TransportResponse};

    async fn read_body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let runtime_dir = tmp.path().join("run");

    let stored_objects: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let objects_ref = stored_objects.clone();

    let s3_mock = Arc::new(MockTransport::new(move |req| {
        if req.method == "PUT" {
            let key = req.url.split('/').skip(4).collect::<Vec<_>>().join("/");
            objects_ref
                .lock()
                .unwrap()
                .insert(key, req.body.to_vec());
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
        if req.method == "HEAD" {
            let key = req.url.split('/').skip(4).collect::<Vec<_>>().join("/");
            let exists = objects_ref.lock().unwrap().contains_key(&key);
            return Ok(TransportResponse {
                status: if exists { 200 } else { 404 },
                headers: HashMap::new(),
                body: Vec::new(),
            });
        }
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

    let state = Arc::new(DaemonState::new(runtime_dir, true));
    *state.cloud_transport.lock().unwrap() = Some(s3_mock);
    let app = tarfsd::build_router(state.clone());

    // 1. POST /api/v1/cloud/config
    let cfg_body = serde_json::json!({
        "provider": "s3",
        "namespace": "TarFS",
        "vault_name": "VaultAlpha",
        "s3_bucket": "test-bucket",
        "s3_region": "us-east-1",
        "s3_access_key": "AKIA_TEST",
        "secret": "SECRET_TEST"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(cfg_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = read_body_json(resp).await;
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["provider"], "s3");

    // 2. POST /api/v1/cloud/test (empty body and `{}` JSON body both fall back to saved state)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = read_body_json(resp).await;
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["ok"], true);
    assert_eq!(json["data"]["provider"], "s3");

    let resp_empty_json = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/test")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_empty_json.status(), StatusCode::OK);
    let json_empty = read_body_json(resp_empty_json).await;
    assert_eq!(json_empty["ok"], true);
    assert_eq!(json_empty["data"]["ok"], true);
    assert_eq!(json_empty["data"]["provider"], "s3");

    // 3. GET /api/v1/cloud/vaults
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/cloud/vaults")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = read_body_json(resp).await;
    assert_eq!(json["ok"], true);
    assert_eq!(
        json["data"]["vaults"],
        serde_json::json!(["VaultAlpha", "VaultBeta"])
    );

    // 4. Init vault (uses configured cloud provider), snapshot non_blocking, and verify durability
    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "test-password-123"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let init_json = read_body_json(resp).await;
    assert_eq!(init_json["ok"], true);

    let mgr = state.get_vault(None).unwrap();
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("hello.txt", b"hello cloud").unwrap();

    let snap_body = serde_json::json!({
        "message": "cloud non-blocking snap",
        "non_blocking": true
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(snap_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let snap_json = read_body_json(resp).await;
    assert_eq!(snap_json["ok"], true);
    let layer_id = snap_json["data"]["layer_id"].as_str().unwrap().to_string();

    // 5. POST /api/v1/views/main/verify-durability
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/verify-durability")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let verify_json = read_body_json(resp).await;
    assert_eq!(verify_json["ok"], true);
    let confirmed = verify_json["data"]["confirmed_layers"]
        .as_array()
        .unwrap();
    assert!(confirmed.iter().any(|v| v.as_str() == Some(&layer_id)));
}

#[tokio::test]
async fn test_init_uploads_and_fresh_unlock_downloads_vault_header() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault_src");
    let cache_dir = tmp.path().join("cache_src");
    let remote_dir = tmp.path().join("remote_cloud");

    let state1 = Arc::new(DaemonState::default());
    let app1 = build_router(state1);

    // 1. Init on Mac A with remote_dir -> must upload tarfs.vault to remote
    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "fresh-mac-password",
        "remote_dir": remote_dir.to_string_lossy(),
    });
    let resp = app1
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        remote_dir.join("tarfs.vault").exists(),
        "POST /api/v1/vaults/init must upload tarfs.vault to remote provider"
    );

    // 2. Fresh Mac B: completely empty vault_dir & cache_dir, unlock from remote_dir
    let fresh_vault_dir = tmp.path().join("vault_fresh_mac");
    let fresh_cache_dir = tmp.path().join("cache_fresh_mac");
    let state2 = Arc::new(DaemonState::default());
    let app2 = build_router(state2.clone());

    let unlock_body = serde_json::json!({
        "vault_dir": fresh_vault_dir.to_string_lossy(),
        "cache_dir": fresh_cache_dir.to_string_lossy(),
        "passphrase": "fresh-mac-password",
        "remote_dir": remote_dir.to_string_lossy(),
    });
    let resp = app2
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/unlock")
                .header("content-type", "application/json")
                .body(Body::from(unlock_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let unlock_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(unlock_json["ok"], true);
    assert!(
        fresh_vault_dir.join("tarfs.vault").exists(),
        "POST /api/v1/vaults/unlock must bootstrap tarfs.vault on a fresh Mac"
    );
    let mgr2 = state2.get_vault(None).unwrap();
    let views = mgr2.list_views().unwrap();
    assert!(
        views.iter().any(|v| v.view_name == "main"),
        "Fresh-Mac list_views() must enumerate remote 'main' view"
    );
    assert!(mgr2.open_view("main").is_ok());
}

#[tokio::test]
async fn test_multi_vault_cloud_config_derives_distinct_vault_names() {
    use std::collections::HashMap;
    use tarfs_cloud::{MockTransport, TransportResponse};

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let objects: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let objects_cl = objects.clone();

    let s3_mock = Arc::new(MockTransport::new(move |req| {
        let mut store = objects_cl.lock().unwrap();
        let path = req.url.split('?').next().unwrap_or(&req.url).to_string();
        match req.method.as_str() {
            "PUT" => {
                store.insert(path, req.body.to_vec());
                Ok(TransportResponse {
                    status: 200,
                    headers: HashMap::new(),
                    body: Vec::new(),
                })
            }
            "GET" => {
                if req.url.contains("list-type=2") {
                    let prefix_param = req
                        .url
                        .split("prefix=")
                        .nth(1)
                        .and_then(|s| s.split('&').next())
                        .unwrap_or("");
                    let decoded_prefix = prefix_param.replace("%2F", "/");
                    let mut contents = String::new();
                    for k in store.keys() {
                        if let Some(idx) = k.find("TarFS/") {
                            let rel = &k[idx..];
                            if rel.starts_with(&decoded_prefix) {
                                contents.push_str(&format!("<Contents><Key>{rel}</Key></Contents>"));
                            }
                        }
                    }
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>{contents}</ListBucketResult>"#
                    );
                    Ok(TransportResponse {
                        status: 200,
                        headers: HashMap::new(),
                        body: xml.into_bytes(),
                    })
                } else if let Some(data) = store.get(&path) {
                    Ok(TransportResponse {
                        status: 200,
                        headers: HashMap::new(),
                        body: data.clone(),
                    })
                } else {
                    Ok(TransportResponse {
                        status: 404,
                        headers: HashMap::new(),
                        body: Vec::new(),
                    })
                }
            }
            "HEAD" => {
                let status = if store.contains_key(&path) { 200 } else { 404 };
                Ok(TransportResponse {
                    status,
                    headers: HashMap::new(),
                    body: Vec::new(),
                })
            }
            _ => Ok(TransportResponse {
                status: 405,
                headers: HashMap::new(),
                body: Vec::new(),
            }),
        }
    }));

    let state = Arc::new(DaemonState::new(runtime_dir, true));
    *state.cloud_transport.lock().unwrap() = Some(s3_mock);
    let app = tarfsd::build_router(state.clone());

    let cfg_body = serde_json::json!({
        "provider": "s3",
        "namespace": "TarFS",
        "s3_bucket": "test-bucket",
        "s3_region": "us-east-1",
        "s3_access_key": "AKIA_TEST",
        "secret": "SECRET_TEST"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(cfg_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    for (name, pass) in [("TestVault", "pass-one"), ("TestVault2", "pass-two")] {
        let init_body = serde_json::json!({
            "vault_dir": tmp.path().join("vaults").join(name).to_string_lossy(),
            "cache_dir": tmp.path().join("cache").join(name).to_string_lossy(),
            "passphrase": pass,
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/vaults/init")
                    .header("content-type", "application/json")
                    .body(Body::from(init_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["ok"], true, "init failed for {name}: {json}");
    }

    let keys: Vec<String> = objects.lock().unwrap().keys().cloned().collect();
    assert!(
        keys.iter().any(|k| k.contains("TarFS/TestVault/")),
        "expected TarFS/TestVault/ prefix in {keys:?}"
    );
    assert!(
        keys.iter().any(|k| k.contains("TarFS/TestVault2/")),
        "expected TarFS/TestVault2/ prefix in {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("TarFS/default/")),
        "must not fall back to TarFS/default/ in {keys:?}"
    );

    // Re-unlock TestVault in a fresh daemon sharing the same cloud store and open 'main'
    let state2 = Arc::new(DaemonState::new(tmp.path().join("runtime2"), true));
    *state2.cloud_transport.lock().unwrap() = state.cloud_transport.lock().unwrap().clone();
    *state2.cloud_config.lock().unwrap() = state.cloud_config.lock().unwrap().clone();
    *state2.cloud_secret.lock().unwrap() = state.cloud_secret.lock().unwrap().clone();
    let app2 = tarfsd::build_router(state2.clone());

    let unlock_body = serde_json::json!({
        "vault_dir": tmp.path().join("vaults/TestVault").to_string_lossy(),
        "cache_dir": tmp.path().join("cache/TestVault").to_string_lossy(),
        "passphrase": "pass-one",
    });
    let resp = app2
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/unlock")
                .header("content-type", "application/json")
                .body(Body::from(unlock_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mgr = state2.get_vault(None).unwrap();
    assert!(
        mgr.open_view("main").is_ok(),
        "TestVault main view must decrypt cleanly without TestVault2 collision"
    );
}

#[tokio::test]
async fn test_init_vault_cleans_up_on_remote_failure_and_rejects_existing() {
    use std::collections::HashMap;
    use tarfs_cloud::{MockTransport, TransportResponse};

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let fail_remote = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let fail_cl = fail_remote.clone();

    let s3_mock = Arc::new(MockTransport::new(move |_req| {
        if fail_cl.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(TransportResponse {
                status: 401,
                headers: HashMap::new(),
                body: b"Unauthorized".to_vec(),
            });
        }
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body: Vec::new(),
        })
    }));

    let state = Arc::new(DaemonState::new(runtime_dir, true));
    *state.cloud_transport.lock().unwrap() = Some(s3_mock);
    let app = tarfsd::build_router(state.clone());

    let cfg_body = serde_json::json!({
        "provider": "s3",
        "namespace": "TarFS",
        "s3_bucket": "test-bucket",
        "s3_region": "us-east-1",
        "s3_access_key": "AKIA_TEST",
        "secret": "SECRET_TEST"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(cfg_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let vault_dir = tmp.path().join("vaults/RetryVault");
    let cache_dir = tmp.path().join("cache/RetryVault");
    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "retry-password",
    });

    // 1. Remote fails with 401 -> init fails AND cleans up newly created vault_dir/cache_dir
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::OK);
    assert!(
        !vault_dir.exists(),
        "failed init must clean up newly created vault_dir"
    );
    assert!(
        !cache_dir.exists(),
        "failed init must clean up newly created cache_dir"
    );

    // 2. Remote succeeds -> retry init succeeds cleanly
    fail_remote.store(false, std::sync::atomic::Ordering::SeqCst);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Re-initializing an existing vault_dir is rejected explicitly
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        json["error"]
            .as_str()
            .unwrap_or("")
            .contains("already exists"),
        "expected 'already exists' error, got {json}"
    );
}

#[tokio::test]
async fn test_vault_lock_rejects_while_mounted_and_succeeds_after_unmount() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");
    std::fs::create_dir_all(&mount_dir).unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let state = Arc::new(DaemonState::new(runtime_dir, true));
    let app = tarfsd::build_router(state.clone());

    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "lock-test-password",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let init_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let vid = init_json["data"]["vault_id"].as_str().unwrap().to_string();

    let mount_body = serde_json::json!({
        "mount_point": mount_dir.to_string_lossy(),
        "local_only": true,
        "vault_id": vid,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Locking while mounted must be rejected
    let lock_body = serde_json::json!({ "vault_id": vid });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/lock")
                .header("content-type", "application/json")
                .body(Body::from(lock_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Unmount first, then lock succeeds
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/unmount")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/lock")
                .header("content-type", "application/json")
                .body(Body::from(lock_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(state.list_vault_ids().is_empty());
}

#[tokio::test]
async fn test_mounted_snapshot_commits_dirty_files_even_after_list_views_and_status_polls() {
    use std::collections::HashMap;
    use tarfs_cloud::{MockTransport, TransportResponse};

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");
    std::fs::create_dir_all(&mount_dir).unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let objects: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let objects_cl = objects.clone();

    let s3_mock = Arc::new(MockTransport::new(move |req| {
        let mut store = objects_cl.lock().unwrap();
        let path = req.url.split('?').next().unwrap_or(&req.url).to_string();
        match req.method.as_str() {
            "PUT" => {
                store.insert(path, req.body.to_vec());
                Ok(TransportResponse {
                    status: 200,
                    headers: HashMap::new(),
                    body: Vec::new(),
                })
            }
            "GET" => {
                if req.url.contains("list-type=2") {
                    let prefix_param = req
                        .url
                        .split("prefix=")
                        .nth(1)
                        .and_then(|s| s.split('&').next())
                        .unwrap_or("");
                    let decoded_prefix = prefix_param.replace("%2F", "/");
                    let mut contents = String::new();
                    for k in store.keys() {
                        if let Some(idx) = k.find("TarFS/") {
                            let rel = &k[idx..];
                            if rel.starts_with(&decoded_prefix) {
                                contents.push_str(&format!("<Contents><Key>{rel}</Key></Contents>"));
                            }
                        }
                    }
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>{contents}</ListBucketResult>"#
                    );
                    Ok(TransportResponse {
                        status: 200,
                        headers: HashMap::new(),
                        body: xml.into_bytes(),
                    })
                } else if let Some(data) = store.get(&path) {
                    Ok(TransportResponse {
                        status: 200,
                        headers: HashMap::new(),
                        body: data.clone(),
                    })
                } else {
                    Ok(TransportResponse {
                        status: 404,
                        headers: HashMap::new(),
                        body: Vec::new(),
                    })
                }
            }
            "HEAD" => {
                let status = if store.contains_key(&path) { 200 } else { 404 };
                Ok(TransportResponse {
                    status,
                    headers: HashMap::new(),
                    body: Vec::new(),
                })
            }
            _ => Ok(TransportResponse {
                status: 405,
                headers: HashMap::new(),
                body: Vec::new(),
            }),
        }
    }));

    let state = Arc::new(DaemonState::new(runtime_dir, true));
    *state.cloud_transport.lock().unwrap() = Some(s3_mock);
    let app = tarfsd::build_router(state.clone());

    let cfg_body = serde_json::json!({
        "provider": "s3",
        "namespace": "TarFS",
        "s3_bucket": "test-bucket",
        "s3_region": "us-east-1",
        "s3_access_key": "AKIA_TEST",
        "secret": "SECRET_TEST"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(cfg_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "snap-test-password",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mount_body = serde_json::json!({
        "mount_point": mount_dir.to_string_lossy(),
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mount_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Write a file to the mount directory, poll /status and /views, sync, check /dirty, then snapshot
    std::fs::write(mount_dir.join("hello.txt"), b"hello tarfs world").unwrap();

    for uri in ["/api/v1/status", "/api/v1/views"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().method("GET").uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/sync")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/dirty")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let dirty_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        dirty_json["data"].as_object().is_some_and(|m| m.contains_key("hello.txt")),
        "expected hello.txt in /dirty, got {dirty_json}"
    );

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"message":"with file","force":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let snap_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(snap_json["data"]["files_committed"], 1, "snapshot response: {snap_json}");
}

#[tokio::test]
async fn test_cloud_config_refreshes_remote_provider_on_unlocked_vaults() {
    use std::collections::HashMap;
    use tarfs_cloud::{MockTransport, TransportResponse};

    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let vault_dir = tmp.path().join("MyCloudVault");
    let cache_dir = tmp.path().join("cache");

    let state = Arc::new(DaemonState::new(runtime_dir, true));
    let mock_transport = Arc::new(MockTransport::new(|req| {
        let body = if req.method == "POST" {
            br#"{"id":"folder-1","name":"TarFS"}"#.to_vec()
        } else {
            br#"{"files":[]}"#.to_vec()
        };
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::new(),
            body,
        })
    }));
    *state.cloud_transport.lock().unwrap() = Some(mock_transport);
    let app = build_router(state.clone());

    // 1. Init vault before cloud config is set -> no remote_provider yet
    let init_body = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "pass",
    })
    .to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mgr = state.get_vault(None).unwrap();
    assert!(mgr.remote_provider().is_none());

    // 2. Post cloud config while vault remains unlocked -> remote_provider must be attached
    let sync_dir = tmp.path().join("sync_dir");
    std::fs::create_dir_all(&sync_dir).unwrap();
    let cfg_body = serde_json::json!({
        "provider": "local_sync",
        "local_sync_folder": sync_dir.to_string_lossy(),
        "namespace": "TarFS"
    })
    .to_string();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(cfg_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let cfg_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(cfg_json["ok"], true, "cloud/config response: {cfg_json}");
    assert!(
        mgr.remote_provider().is_some(),
        "POST /api/v1/cloud/config must refresh remote_provider on already-unlocked vaults; state_cfg={:?}, vault_count={}",
        state.cloud_config.lock().unwrap().as_ref().map(|c| c.provider),
        state.vaults.lock().unwrap().len(),
    );
}

#[tokio::test]
async fn test_macos_bug_11_shared_oauth_manager_in_daemon_state() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    let cfg_body = serde_json::json!({
        "provider": "gdrive",
        "namespace": "TarFS",
        "client_id": "test-client-id",
        "secret": "ya29.shared-token-1"
    })
    .to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(cfg_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mgr1 = state
        .oauth_manager
        .lock()
        .unwrap()
        .clone()
        .expect("oauth_manager must be populated for gdrive");
    assert_eq!(mgr1.get_access_token().unwrap().as_str(), "ya29.shared-token-1");

    // Reconfiguring with a new token replaces the shared oauth_manager
    let cfg_body2 = serde_json::json!({
        "provider": "gdrive",
        "namespace": "TarFS",
        "client_id": "test-client-id",
        "secret": "ya29.shared-token-2"
    })
    .to_string();
    let resp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(cfg_body2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let mgr2 = state.oauth_manager.lock().unwrap().clone().unwrap();
    assert_eq!(mgr2.get_access_token().unwrap().as_str(), "ya29.shared-token-2");

    let _ = tmp;
}

#[tokio::test]
async fn test_two_vaults_mount_main_simultaneously_and_reject_mount_point_collision() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let v1_dir = tmp.path().join("VaultOne");
    let v1_cache = tmp.path().join("cache1");
    let v1_mount = tmp.path().join("mnt1");
    let v2_dir = tmp.path().join("VaultTwo");
    let v2_cache = tmp.path().join("cache2");
    let v2_mount = tmp.path().join("mnt2");

    let state = Arc::new(DaemonState::new(runtime_dir, true));
    let app = build_router(state.clone());

    // Init VaultOne
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": v1_dir.to_string_lossy(),
                        "cache_dir": v1_cache.to_string_lossy(),
                        "passphrase": "p1",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let b1: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    let vid1 = b1["data"]["vault_id"].as_str().unwrap().to_string();

    // Mount VaultOne's 'main' at mnt1
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_id": vid1,
                        "mount_point": v1_mount.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Init VaultTwo (changes default_vault to VaultTwo)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": v2_dir.to_string_lossy(),
                        "cache_dir": v2_cache.to_string_lossy(),
                        "passphrase": "p2",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let b2: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    let vid2 = b2["data"]["vault_id"].as_str().unwrap().to_string();

    // GET /api/v1/status must NOT attribute VaultOne's mount to VaultTwo!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let status_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    let views = status_json["data"]["views"].as_array().unwrap();
    let v1_entry = views.iter().find(|v| v["vault_id"] == vid1).unwrap();
    let v2_entry = views.iter().find(|v| v["vault_id"] == vid2).unwrap();
    assert_eq!(v1_entry["mount_point"], v1_mount.to_string_lossy().as_ref());
    assert!(v2_entry["mount_point"].is_null());

    // Mounting VaultTwo at the SAME mount point (mnt1) must be rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_id": vid2,
                        "mount_point": v1_mount.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Mounting VaultTwo at its own mount point (mnt2) must succeed alongside VaultOne
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_id": vid2,
                        "mount_point": v2_mount.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(state.mounts.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn test_api_clone_view_from_historical_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(DaemonState::new(tmp.path().join("run"), true));
    let app = build_router(state.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": tmp.path().join("v").to_string_lossy(),
                        "cache_dir": tmp.path().join("c").to_string_lossy(),
                        "passphrase": "pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mgr = state.get_vault(None).unwrap();
    let main = mgr.open_view("main").unwrap();
    main.write("f.txt", 0, b"first").unwrap();
    let s1 = main.snapshot("s1", false).unwrap();
    main.write("f.txt", 0, b"second").unwrap();
    let _s2 = main.snapshot("s2", false).unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/clone")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "source_view": "main",
                        "new_view": "hist-branch",
                        "from_layer_id": s1.layer_id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(body["data"]["head_layer_id"], s1.layer_id);
}

#[tokio::test]
async fn test_macos_bug_22_resolve_remote_provider_rejects_same_vault_and_remote_dir() {
    let dir = tempfile::tempdir().unwrap();
    let vault_dir = dir.path().join("vault-a");
    let cache_dir = dir.path().join("cache-a");
    std::fs::create_dir_all(&vault_dir).unwrap();

    let state = Arc::new(DaemonState::new(dir.path().to_path_buf(), true));
    let app = build_router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": vault_dir.to_str().unwrap(),
                        "cache_dir": cache_dir.to_str().unwrap(),
                        "passphrase": "test-passphrase-123",
                        "remote_dir": vault_dir.to_str().unwrap(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(body["ok"], serde_json::json!(false));
    let err_msg = body["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("must be distinct directories"),
        "expected distinct directories error, got: {err_msg}"
    );
}
