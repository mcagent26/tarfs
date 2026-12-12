//! Comprehensive integration test suite for `tarfsd` REST API endpoints, 3-way merge strategies,
//! mount leases, and lifecycle management.
#![allow(clippy::disallowed_methods)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use std::sync::Arc;
use tarfsd::{build_router, DaemonState};
use tower::ServiceExt;

#[tokio::test]
async fn test_merge_conflict_strategies_api() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_main = tmp.path().join("mnt_main");
    let mount_laptop = tmp.path().join("mnt_laptop");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // 1. Init vault
    let init_req = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "pass",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Mount main and write initial base file
    let mreq = serde_json::json!({
        "mount_point": mount_main.to_string_lossy(),
        "local_only": true,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    std::fs::write(mount_main.join("file.txt"), b"base content").unwrap();

    // Snapshot main
    let sreq = serde_json::json!({ "message": "base commit" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(sreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Unmount main so we can clone and modify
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

    // 3. Clone to laptop
    let creq = serde_json::json!({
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
                .body(Body::from(creq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Mount laptop, modify file.txt to "laptop content", snapshot, unmount
    let mreq = serde_json::json!({
        "mount_point": mount_laptop.to_string_lossy(),
        "local_only": true,
    });
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/laptop/mount")
                .header("content-type", "application/json")
                .body(Body::from(mreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    std::fs::write(mount_laptop.join("file.txt"), b"laptop content").unwrap();
    let sreq = serde_json::json!({ "message": "laptop change" });
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/laptop/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(sreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/laptop/unmount")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // 5. Mount main, modify file.txt to "main content", snapshot
    let mreq = serde_json::json!({
        "mount_point": mount_main.to_string_lossy(),
        "local_only": true,
    });
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(mreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    std::fs::write(mount_main.join("file.txt"), b"main content").unwrap();
    let sreq = serde_json::json!({ "message": "main change" });
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(sreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    // 6. Test 3-way merge with conflict_strategy: "local"
    let merge_req = serde_json::json!({
        "source_view": "laptop",
        "conflict_strategy": "local",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/merge")
                .header("content-type", "application/json")
                .body(Body::from(merge_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify conflicts list is now empty because strategy="local" auto-resolved it!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/conflicts")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()
    ).unwrap();
    let conflicts = body["data"].as_array().unwrap();
    assert_eq!(conflicts.len(), 0);

    // Verify file content on disk is "main content" (local kept)
    let content = std::fs::read_to_string(mount_main.join("file.txt")).unwrap();
    assert_eq!(content, "main content");

    // 7. Verify layer history endpoint
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/layers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 8. Snapshot the resolved merge commit before compaction
    let sreq = serde_json::json!({ "message": "merge commit snapshot" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(sreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 9. Compacting `main` while `laptop` shares ancestry must fail closed (400)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/compact")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 10. Once the shared sibling view is deleted, compaction of `main` succeeds (200)
    let laptop_head = vault_dir.join("heads").join("laptop.head.enc");
    if laptop_head.exists() {
        std::fs::remove_file(laptop_head).unwrap();
    }
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/compact")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body_str = String::from_utf8_lossy(&body_bytes);
    assert_eq!(status, StatusCode::OK, "Compaction failed: {body_str}");
}

#[tokio::test]
async fn test_mount_leases_listing_and_pruning_api() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    let mount_dir = tmp.path().join("mnt");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // Init vault with remote provider
    let init_req = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "remote_dir": remote_dir.to_string_lossy(),
        "passphrase": "pass",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Mount view main writable
    let mreq = serde_json::json!({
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
                .body(Body::from(mreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Query active mount leases
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/vault/mounts")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()
    ).unwrap();
    let rem_mounts = &body["data"]["remote_mounts"]["main"];
    assert!(rem_mounts.as_array().unwrap().len() >= 1);

    // Prune stale leases (no expired leases currently, so pruned should be 0)
    let prune_req = serde_json::json!({ "view": "main" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vault/mounts/prune")
                .header("content-type", "application/json")
                .body(Body::from(prune_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_extension_vfs_io_and_mount_backend_routes() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // 1. Init vault
    let init_req = serde_json::json!({
        "vault_dir": vault_dir.to_string_lossy(),
        "cache_dir": cache_dir.to_string_lossy(),
        "passphrase": "pass",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(init_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Reject invalid and unavailable mount_backend ("invalid_backend", "fskit", "fileprovider")
    for rejected in ["invalid_backend", "fskit", "fileprovider"] {
        let bad_mount = serde_json::json!({
            "mount_point": mount_dir.to_string_lossy(),
            "local_only": true,
            "mount_backend": rejected,
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/views/main/mount")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_mount.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "expected 400 for {rejected}");
        let bad_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(bad_body["ok"], false);
    }

    // 3. Mount with supported mount_backend ("projection") and verify status reports it
    let good_mount = serde_json::json!({
        "mount_point": mount_dir.to_string_lossy(),
        "local_only": true,
        "mount_backend": "projection",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(good_mount.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let mount_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(mount_body["ok"], true);
    assert_eq!(mount_body["data"]["requested_backend"], "projection");
    assert_eq!(mount_body["data"]["active_backend"], "projection");

    let status_resp = app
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
    let status_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(status_resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(
        status_body["data"]["supported_mount_backends"],
        serde_json::json!(["projection"])
    );
    assert_eq!(
        status_body["data"]["views"][0]["mount_backend"],
        "projection"
    );

    // Write a file and a subdirectory and snapshot
    std::fs::create_dir_all(mount_dir.join("sub")).unwrap();
    std::fs::write(mount_dir.join("hello.txt"), b"Hello Extension I/O!").unwrap();
    let sreq = serde_json::json!({ "message": "commit" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(sreq.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Verify /files includes is_dir
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/files")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let files_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(files_body["ok"], true);
    let entries = files_body["data"].as_array().unwrap();
    let file_entry = entries.iter().find(|e| e["name"] == "hello.txt").unwrap();
    assert_eq!(file_entry["is_dir"], false);
    let dir_entry = entries.iter().find(|e| e["name"] == "sub").unwrap();
    assert_eq!(dir_entry["is_dir"], true);

    // 5. Verify /attr includes is_dir
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/attr?path=hello.txt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let attr_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(attr_body["ok"], true);
    assert_eq!(attr_body["data"]["is_dir"], false);
    assert_eq!(attr_body["data"]["size"], 20);

    // 6. Verify /read returns raw decrypted slice
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/views/main/read?path=hello.txt&offset=6&size=9")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&bytes[..], b"Extension");
}

#[tokio::test]
async fn test_mounted_compact_then_snapshot_refreshes_mount_handle() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");
    std::fs::create_dir_all(&mount_dir).unwrap();

    let state = Arc::new(DaemonState::default());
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
                        "vault_dir": vault_dir.to_string_lossy(),
                        "cache_dir": cache_dir.to_string_lossy(),
                        "passphrase": "pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Mount main
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mount_dir.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Snapshot 1 & 2 via mounted dir
    for (name, data) in [("f1.txt", "one"), ("f2.txt", "two")] {
        std::fs::write(mount_dir.join(name), data).unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/views/main/snapshot")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::json!({ "message": name }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Compact while mounted
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/compact")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cbody: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(cbody["ok"], true, "compact failed: {cbody}");

    // Write f3.txt on the active mount: direct unmount must be rejected while dirty!
    std::fs::write(mount_dir.join("f3.txt"), "three").unwrap();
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
    assert!(mount_dir.join("f3.txt").exists(), "dirty file in mount dir must not be wiped on rejected unmount");

    // Snapshot f3.txt, then unmount must succeed
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({ "message": "after-compact" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sbody: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert_eq!(sbody["ok"], true, "post-compact snapshot failed: {sbody}");

    // Unmount cleanly
    let _ = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/unmount")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn test_sqlite_tracked_mounts_and_detached_recovery_api() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("run");
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");
    std::fs::create_dir_all(&mount_dir).unwrap();

    // 1. Start daemon, init vault, mount main, write uncommitted file
    {
        let state = Arc::new(DaemonState::new(runtime_dir.clone(), true));
        let app = build_router(state);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/vaults/init")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "vault_dir": vault_dir.to_string_lossy(),
                            "cache_dir": cache_dir.to_string_lossy(),
                            "passphrase": "pass",
                        })
                        .to_string(),
                    ))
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
                    .uri("/api/v1/views/main/mount")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "mount_point": mount_dir.to_string_lossy(),
                            "local_only": true,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        std::fs::write(mount_dir.join("unsaved.txt"), "crash-work").unwrap();
    }

    // 2. Simulate restart: new DaemonState on same runtime_dir (vault is locked!)
    let state2 = Arc::new(DaemonState::new(runtime_dir.clone(), true));
    let app2 = build_router(state2);

    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/mounts/detached")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let dbody: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    let arr = dbody["data"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["view_name"], "main");
    assert_eq!(arr[0]["locked"], true);
    assert_eq!(arr[0]["has_leftover_files"], true);

    // 3. Unlock and recover-as new view "recovered-branch"
    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/unlock")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": vault_dir.to_string_lossy(),
                        "cache_dir": cache_dir.to_string_lossy(),
                        "passphrase": "pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app2
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/recover-as")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "new_view": "recovered-branch",
                        "mount_point": mount_dir.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!mount_dir.join("unsaved.txt").exists(), "mount dir must be cleaned after recover-as");

    // 4. Detached list must now be empty
    let resp = app2
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/mounts/detached")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let dbody2: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
    )
    .unwrap();
    assert!(dbody2["data"].as_array().unwrap().is_empty());
}

struct SlowRemoteProvider {
    inner: Arc<dyn tarfs_vfs::RemoteStorageProvider>,
    delay: std::time::Duration,
}

impl tarfs_tar::LayerRangeReader for SlowRemoteProvider {
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> anyhow::Result<Vec<u8>> {
        self.inner.read_layer_range(layer_id, offset, len)
    }
}

impl tarfs_vfs::RemoteStorageProvider for SlowRemoteProvider {
    fn provider_name(&self) -> &str {
        self.inner.provider_name()
    }
    fn stage_layer_writer(
        &self,
        layer_id: &str,
    ) -> anyhow::Result<Box<dyn tarfs_vfs::StagedLayerWriter>> {
        self.inner.stage_layer_writer(layer_id)
    }
    fn upload_layer_stream(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn std::io::Read,
        tar_len: u64,
        idx_bytes: &[u8],
    ) -> anyhow::Result<()> {
        self.inner
            .upload_layer_stream(layer_id, tar_reader, tar_len, idx_bytes)
    }
    fn upload_layer_stream_with_progress(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn std::io::Read,
        tar_len: u64,
        idx_bytes: &[u8],
        progress: Option<&tarfs_vfs::RemoteTransferProgress>,
    ) -> anyhow::Result<()> {
        for _ in 0..5 {
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            std::thread::sleep(self.delay / 5);
        }
        self.inner
            .upload_layer_stream_with_progress(layer_id, tar_reader, tar_len, idx_bytes, progress)
    }
    fn verify_remote_durability(&self, layer_id: &str) -> anyhow::Result<bool> {
        self.inner.verify_remote_durability(layer_id)
    }
    fn get_view_head(&self, view_name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        std::thread::sleep(self.delay);
        self.inner.get_view_head(view_name)
    }
    fn list_remote_views(&self) -> anyhow::Result<Vec<String>> {
        self.inner.list_remote_views()
    }
    fn get_layer_tar_stream(
        &self,
        layer_id: &str,
        writer: &mut dyn std::io::Write,
    ) -> anyhow::Result<bool> {
        self.inner.get_layer_tar_stream(layer_id, writer)
    }
    fn get_layer_idx(&self, layer_id: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.get_layer_idx(layer_id)
    }
    fn register_mount(&self, view_name: &str, record: &tarfs_vfs::MountRecord) -> anyhow::Result<()> {
        self.inner.register_mount(view_name, record)
    }
    fn remove_mount(&self, view_name: &str, mount_id: &str) -> anyhow::Result<bool> {
        self.inner.remove_mount(view_name, mount_id)
    }
    fn delete_layer(&self, layer_id: &str) -> anyhow::Result<bool> {
        self.inner.delete_layer(layer_id)
    }
    fn list_remote_layers(&self) -> anyhow::Result<Option<Vec<String>>> {
        self.inner.list_remote_layers()
    }
    fn delete_remote_view(&self, view_name: &str) -> anyhow::Result<bool> {
        self.inner.delete_remote_view(view_name)
    }
    fn list_mounts(
        &self,
        view_name: &str,
        include_expired: bool,
    ) -> anyhow::Result<Vec<tarfs_vfs::MountRecord>> {
        self.inner.list_mounts(view_name, include_expired)
    }
    fn trim_subsumed_head(
        &self,
        view_name: &str,
        head_id: &str,
        retained_tip_id: &str,
        proof: &tarfs_vfs::SubsumptionProof,
    ) -> anyhow::Result<bool> {
        self.inner
            .trim_subsumed_head(view_name, head_id, retained_tip_id, proof)
    }
    fn publish_view_head(
        &self,
        view_name: &str,
        head_id: &str,
        data: &[u8],
    ) -> anyhow::Result<()> {
        self.inner.publish_view_head(view_name, head_id, data)
    }
    fn list_view_heads(&self, view_name: &str) -> anyhow::Result<Vec<String>> {
        self.inner.list_view_heads(view_name)
    }
    fn get_view_head_by_id(
        &self,
        view_name: &str,
        head_id: &str,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.get_view_head_by_id(view_name, head_id)
    }
}

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn test_async_task_lifecycle_conflict_status_latency_and_cancellation() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    let mount_dir = tmp.path().join("mnt");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let base_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
        tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir.clone()),
    );
    let slow_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(SlowRemoteProvider {
        inner: base_provider,
        delay: std::time::Duration::from_millis(250),
    });

    let mgr = tarfs_vfs::VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "pass",
        None,
    )
    .unwrap();
    mgr.set_remote_provider(slow_provider);
    let view = mgr.open_view("main").unwrap();
    view.write_full_file("doc.txt", b"async task payload").unwrap();

    let state = Arc::new(DaemonState::default());
    state.add_vault(mgr.clone());
    let app = build_router(state.clone());

    // 1. POST /api/v1/views/main/snapshot?async=true returns 202 Accepted immediately
    let t0 = std::time::Instant::now();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot?async=true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"message":"slow async snap"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(50),
        "Async snapshot must return 202 immediately"
    );
    let body = json_body(resp).await;
    let task_id = body["data"]["task_id"].as_str().unwrap().to_string();
    assert!(task_id.starts_with("task_"));

    // 2. /api/v1/status stays sub-50ms while slow task runs
    let s0 = std::time::Instant::now();
    let sresp = app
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
    assert_eq!(sresp.status(), StatusCode::OK);
    assert!(
        s0.elapsed() < std::time::Duration::from_millis(50),
        "/api/v1/status must remain sub-50ms during slow task"
    );

    // 3. Concurrent mutation on same (vault, view) returns 409 Conflict with active_task_id
    let cresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/compact")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cresp.status(), StatusCode::CONFLICT);
    let cbody = json_body(cresp).await;
    assert_eq!(cbody["data"]["active_task_id"], task_id);

    // 4. Poll GET /api/v1/tasks/:task_id until succeeded
    let final_task = loop {
        let tresp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/tasks/{task_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tresp.status(), StatusCode::OK);
        let tbody = json_body(tresp).await;
        let st = tbody["data"]["status"].as_str().unwrap().to_string();
        if st == "succeeded" || st == "failed" || st == "cancelled" {
            break tbody["data"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(final_task["status"], "succeeded");
    assert_eq!(final_task["progress_pct"], 100);
    let head_after_snap = mgr.open_view("main").unwrap().head_layer_id();
    assert!(head_after_snap.is_some());

    // 5. Cooperative cancellation: start another slow snapshot and cancel it
    mgr.open_view("main")
        .unwrap()
        .write_full_file("cancel.txt", b"should not commit")
        .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot?async=true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"message":"to be cancelled"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let cancel_tid = json_body(resp).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    let cancel_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/tasks/{cancel_tid}/cancel"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    let cancelled_task = loop {
        let tresp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/tasks/{cancel_tid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let tbody = json_body(tresp).await;
        let st = tbody["data"]["status"].as_str().unwrap().to_string();
        if st == "succeeded" || st == "failed" || st == "cancelled" {
            break tbody["data"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(cancelled_task["status"], "cancelled");
    assert_eq!(
        mgr.open_view("main").unwrap().head_layer_id(),
        head_after_snap,
        "Cancelled snapshot must leave committed ViewHead untouched"
    );

    // 6. Async failure transition (non-existent view)
    let fresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/no-such-view/compact?async=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fresp.status(), StatusCode::ACCEPTED);
    let fail_tid = json_body(fresp).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    let failed_task = loop {
        let tresp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/tasks/{fail_tid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let tbody = json_body(tresp).await;
        let st = tbody["data"]["status"].as_str().unwrap().to_string();
        if st == "succeeded" || st == "failed" || st == "cancelled" {
            break tbody["data"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(failed_task["status"], "failed");
    assert!(failed_task["error"].as_str().is_some());

    // 7. Slow api_mount_view drops state.mounts lock before I/O so /api/v1/status stays sub-50ms
    let mresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount?async=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mount_dir.to_string_lossy(),
                        "local_only": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::ACCEPTED);
    let mount_tid = json_body(mresp).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ms0 = std::time::Instant::now();
    let msresp = app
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
    assert_eq!(msresp.status(), StatusCode::OK);
    assert!(
        ms0.elapsed() < std::time::Duration::from_millis(50),
        "/api/v1/status must not block on state.mounts during api_mount_view"
    );

    let mount_task = loop {
        let tresp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/tasks/{mount_tid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let tbody = json_body(tresp).await;
        let st = tbody["data"]["status"].as_str().unwrap().to_string();
        if st == "succeeded" || st == "failed" || st == "cancelled" {
            break tbody["data"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(mount_task["status"], "succeeded");

    // 8. GET /api/v1/tasks lists finished tasks
    let lresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lresp.status(), StatusCode::OK);
    let list = json_body(lresp).await["data"].as_array().unwrap().clone();
    assert!(list.len() >= 4);
}

#[test]
fn test_task_manager_bounded_history_eviction() {
    let tm = Arc::new(tarfsd::TaskManager::with_limits(
        3,
        std::time::Duration::from_secs(600),
    ));
    let mut ids = Vec::new();
    for i in 0..5 {
        let h = tm
            .try_start_task(
                tarfsd::TaskKind::Sync,
                Some("v1".to_string()),
                Some("main".to_string()),
                Some(("v1".to_string(), "main".to_string())),
                format!("step {i}"),
            )
            .unwrap();
        let tid = h.task_id().to_string();
        ids.push(tid);
        h.succeed(serde_json::json!({ "i": i }));
    }

    let listed = tm.list_tasks();
    assert_eq!(listed.len(), 3);
    assert!(tm.get_task(&ids[0]).is_none(), "oldest task 0 must be evicted");
    assert!(tm.get_task(&ids[1]).is_none(), "oldest task 1 must be evicted");
    assert!(tm.get_task(&ids[2]).is_some());
    assert!(tm.get_task(&ids[3]).is_some());
    assert!(tm.get_task(&ids[4]).is_some());
}

#[tokio::test]
async fn test_concurrent_mount_and_unmount_no_lock_inversion() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mnt_main = tmp.path().join("mnt_main");
    let mnt_dev = tmp.path().join("mnt_dev");

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.open_view("main")
        .unwrap()
        .write_full_file("main.txt", b"main")
        .unwrap();
    mgr.open_view("main")
        .unwrap()
        .snapshot("init", false)
        .unwrap();
    mgr.clone_view("main", "dev").unwrap();

    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr.clone());
    let app = build_router(state.clone());

    // Mount main first
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt_main.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Hold main's handle lock briefly while concurrently running unmount(main) and mount(dev)
    let (_, main_handle_arc) = state.get_mount_for_vault(Some(&vid), "main").unwrap().unwrap();
    let hold_task = tokio::task::spawn_blocking(move || {
        let _g = main_handle_arc.lock().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(120));
    });

    tokio::time::sleep(std::time::Duration::from_millis(15)).await;

    let unmount_fut = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/views/main/unmount")
            .body(Body::empty())
            .unwrap(),
    );
    let mount_dev_fut = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/views/dev/mount")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "mount_point": mnt_dev.to_string_lossy(),
                    "local_only": true,
                })
                .to_string(),
            ))
            .unwrap(),
    );

    let (unmount_res, mount_dev_res) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        async { tokio::join!(unmount_fut, mount_dev_fut) },
    )
    .await
    .expect("Concurrent mount and unmount must not deadlock");

    hold_task.await.unwrap();
    assert_eq!(unmount_res.unwrap().status(), StatusCode::OK);
    assert_eq!(mount_dev_res.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn test_concurrent_mounts_same_path_atomic_reservation() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    let mnt_shared = tmp.path().join("mnt_shared");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let base_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
        tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir),
    );
    let slow_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(SlowRemoteProvider {
        inner: base_provider,
        delay: std::time::Duration::from_millis(250),
    });

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(slow_provider);
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("owner.txt", b"from-main").unwrap();
    main.snapshot("main snap", false).unwrap();
    mgr.clone_view("main", "dev").unwrap();
    let dev = mgr.open_view("dev").unwrap();
    dev.write_full_file("owner.txt", b"from-dev").unwrap();
    dev.snapshot("dev snap", false).unwrap();

    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr);
    let app = build_router(state.clone());

    // 1. Start slow async mount of `main` at `mnt_shared`
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount?async=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt_shared.to_string_lossy(),
                        "local_only": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let tid1 = json_body(resp1).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Immediately attempt to mount `dev` at the same `mnt_shared` path (even with trailing `/./`)
    let non_canon = mnt_shared.join(".");
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/dev/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": non_canon.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);

    // 3. Wait for `main` mount task to finish
    let final_task = loop {
        let tresp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/tasks/{tid1}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let tbody = json_body(tresp).await;
        let st = tbody["data"]["status"].as_str().unwrap().to_string();
        if st == "succeeded" || st == "failed" || st == "cancelled" {
            break tbody["data"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(final_task["status"], "succeeded");

    // 4. Verify `mnt_shared` has `main`'s file and `state.db` only tracks `main`
    assert_eq!(
        std::fs::read(mnt_shared.join("owner.txt")).unwrap(),
        b"from-main"
    );
    let tracked = state.store.list_mounts().unwrap();
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].vault_id, vid);
    assert_eq!(tracked[0].view_name, "main");
}

#[cfg(unix)]
#[tokio::test]
async fn test_concurrent_mounts_symlink_alias_with_dotdot_reserved() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();

    // real/deep exists; link -> real/deep. `<tmp>/link/../shared` resolves via the symlink
    // to `<tmp>/real/shared` (NOT lexically to `<tmp>/shared`).
    let real = tmp.path().join("real");
    std::fs::create_dir_all(real.join("deep")).unwrap();
    std::os::unix::fs::symlink(real.join("deep"), tmp.path().join("link")).unwrap();
    let alias_via_symlink = tmp.path().join("link/../shared");
    let direct = real.join("shared");

    let base_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
        tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir),
    );
    let slow_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(SlowRemoteProvider {
        inner: base_provider,
        delay: std::time::Duration::from_millis(250),
    });

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(slow_provider);
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("owner.txt", b"from-main").unwrap();
    main.snapshot("main snap", false).unwrap();
    mgr.clone_view("main", "dev").unwrap();
    let dev = mgr.open_view("dev").unwrap();
    dev.write_full_file("owner.txt", b"from-dev").unwrap();
    dev.snapshot("dev snap", false).unwrap();

    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr);
    let app = build_router(state.clone());

    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount?async=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": alias_via_symlink.to_string_lossy(),
                        "local_only": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let tid1 = json_body(resp1).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/dev/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": direct.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);

    let final_task = loop {
        let tresp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/tasks/{tid1}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let tbody = json_body(tresp).await;
        let st = tbody["data"]["status"].as_str().unwrap().to_string();
        if st == "succeeded" || st == "failed" || st == "cancelled" {
            break tbody["data"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(final_task["status"], "succeeded");
    assert_eq!(std::fs::read(direct.join("owner.txt")).unwrap(), b"from-main");
    assert!(!tmp.path().join("shared").exists());
    let tracked = state.store.list_mounts().unwrap();
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].vault_id, vid);
    assert_eq!(tracked[0].view_name, "main");
}

#[tokio::test]
async fn test_lock_vault_races_with_in_flight_mount_via_lifecycle_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    let mnt = tmp.path().join("mnt");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let base_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
        tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir),
    );
    let slow_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(SlowRemoteProvider {
        inner: base_provider,
        delay: std::time::Duration::from_millis(250),
    });
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(slow_provider);

    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr);
    let app = build_router(state.clone());

    // Slow async mount in flight (reconcile is slow)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount?async=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let tid = json_body(resp).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Lock while the mount is in flight must be rejected (not report "locked")
    let lock_req = || {
        Request::builder()
            .method("POST")
            .uri("/api/v1/vaults/lock")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "vault_id": vid }).to_string()))
            .unwrap()
    };
    let lresp = app.clone().oneshot(lock_req()).await.unwrap();
    assert_eq!(lresp.status(), StatusCode::CONFLICT);
    assert!(state.get_vault(Some(&vid)).is_ok(), "vault must remain unlocked");

    loop {
        let tbody = json_body(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/api/v1/tasks/{tid}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        if tbody["data"]["status"] == "succeeded" {
            break;
        }
        assert_ne!(tbody["data"]["status"], "failed", "{tbody}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // After the mount completes the lock is rejected because the view is mounted
    let lresp = app.clone().oneshot(lock_req()).await.unwrap();
    assert_eq!(lresp.status(), StatusCode::BAD_REQUEST);
    assert!(state.get_vault(Some(&vid)).is_ok());

    // While a lock holds the gate, new mounts are rejected
    let guard = state.begin_vault_lock(&vid).unwrap();
    let mgr_handle = state.get_vault(Some(&vid)).unwrap();
    assert!(state.begin_vault_mount(&vid, &mgr_handle).is_err());
    assert!(state.begin_vault_lock(&vid).is_err());
    drop(guard);
    let g2 = state.begin_vault_mount(&vid, &mgr_handle).unwrap();
    assert!(state.begin_vault_lock(&vid).is_err());
    drop(g2);
    assert!(state.begin_vault_lock(&vid).is_ok());
}

#[tokio::test]
async fn test_stale_manager_cannot_mount_after_vault_locked() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mnt = tmp.path().join("mnt");

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr);
    let app = build_router(state.clone());

    // A mount request has already looked up the manager (the point where it would pause)...
    let stale_mgr = state.get_vault(Some(&vid)).unwrap();

    // ...then the vault is locked via the API and the lock guard is released.
    let lresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/lock")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({ "vault_id": vid }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lresp.status(), StatusCode::OK);
    assert!(state.get_vault(Some(&vid)).is_err());

    // Resuming the delayed mount: guard acquisition must now fail for the stale manager.
    assert!(
        state.begin_vault_mount(&vid, &stale_mgr).is_err(),
        "stale manager must not be able to mount after the vault was locked"
    );
    assert!(state.mounts.lock().unwrap().is_empty());
    assert!(!mnt.exists());

    // Re-unlocking registers a different manager: the stale one is still rejected, the new one works.
    let fresh = tarfs_vfs::VaultManager::open_with_passphrase(
        stale_mgr.vault_dir.clone(),
        stale_mgr.cache_root.clone(),
        "pass",
    )
    .unwrap();
    state.add_vault(fresh.clone());
    assert!(state.begin_vault_mount(&vid, &stale_mgr).is_err());
    assert!(state.begin_vault_mount(&vid, &fresh).is_ok());
}

#[tokio::test]
async fn test_status_does_not_hold_mounts_map_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mnt_main = tmp.path().join("mnt_main");

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr);
    let app = build_router(state.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt_main.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Hold the individual handle mutex while calling /api/v1/status; status must stay sub-50ms
    let (_, handle_arc) = state.get_mount_for_vault(Some(&vid), "main").unwrap().unwrap();
    let holder = tokio::task::spawn_blocking(move || {
        let _g = handle_arc.lock().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(120));
    });
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let t0 = std::time::Instant::now();
    let sresp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sresp.status(), StatusCode::OK);
    assert!(t0.elapsed() < std::time::Duration::from_millis(50));
    holder.await.unwrap();
}

#[tokio::test]
async fn test_cloud_config_reconfiguration_gate_returns_409_while_mounted() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let sync_dir_1 = tmp.path().join("sync1");
    let sync_dir_2 = tmp.path().join("sync2");
    let mnt = tmp.path().join("mnt");
    std::fs::create_dir_all(&sync_dir_1).unwrap();
    std::fs::create_dir_all(&sync_dir_2).unwrap();

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());

    // 1. Configure Mode A (local_sync) initially
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "local_sync",
                        "local_sync_folder": sync_dir_1.to_string_lossy(),
                        "namespace": "TarFS",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Init vault and mount main
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    state.add_vault(mgr);
    let mresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::OK);

    // 3. Switching to Mode B (S3) while mounted must fail with 409 Conflict
    let r_mode_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "s3",
                        "s3_bucket": "my-bucket",
                        "s3_region": "us-east-1",
                        "s3_access_key": "AKIA",
                        "secret": "SEC",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_mode_b.status(), StatusCode::CONFLICT);

    // 4. Changing Mode A sync folder or namespace while mounted must fail with 409 Conflict
    let r_change_dir = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "local_sync",
                        "local_sync_folder": sync_dir_2.to_string_lossy(),
                        "namespace": "TarFS",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_change_dir.status(), StatusCode::CONFLICT);

    // 5. Same-provider/destination credential/config refresh while mounted is allowed (200 OK)
    let r_refresh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "local_sync",
                        "local_sync_folder": sync_dir_1.to_string_lossy(),
                        "namespace": "TarFS",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_refresh.status(), StatusCode::OK);

    // 6. Unmount main, then switching to S3 succeeds (200 OK)
    let uresp = app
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
    assert_eq!(uresp.status(), StatusCode::OK);

    let r_after_unmount = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "s3",
                        "s3_bucket": "my-bucket",
                        "s3_region": "us-east-1",
                        "s3_access_key": "AKIA",
                        "secret": "SEC",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_after_unmount.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_cloud_reconfig_and_mount_admission_serialize_atomically() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    let mnt = tmp.path().join("mnt");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let base_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
        tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir),
    );
    let slow_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(SlowRemoteProvider {
        inner: base_provider,
        delay: std::time::Duration::from_millis(250),
    });

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(slow_provider);

    let state = Arc::new(DaemonState::default());
    state.add_vault(mgr);
    let app = build_router(state.clone());

    // 1. Pause a cloud reconfiguration after its no-mount check by holding CloudReconfigGuard;
    //    a concurrent mount attempt must fail with 409 Conflict and not touch state.mounts or disk.
    let reconfig_guard = state.begin_cloud_reconfig().unwrap();
    let mresp_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp_blocked.status(), StatusCode::CONFLICT);
    assert!(state.mounts.lock().unwrap().is_empty());
    assert!(!mnt.exists());
    drop(reconfig_guard);

    // 2. Start a slow async mount (holding VaultMountGuard across reconciliation);
    //    a concurrent POST /api/v1/cloud/config destination switch must fail with 409 Conflict.
    let mresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount?async=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::ACCEPTED);
    let tid = json_body(mresp).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    let cfg_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "s3",
                        "s3_bucket": "race-bucket",
                        "s3_region": "us-east-1",
                        "s3_access_key": "AKIA",
                        "secret": "SEC",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cfg_blocked.status(), StatusCode::CONFLICT);

    // 3. Wait for mount to finish, unmount, and verify cloud/config succeeds afterward.
    loop {
        let tbody = json_body(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/api/v1/tasks/{tid}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        if tbody["data"]["status"] == "succeeded" {
            break;
        }
        assert_ne!(tbody["data"]["status"], "failed", "{tbody}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let uresp = app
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
    assert_eq!(uresp.status(), StatusCode::OK);

    let cfg_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/cloud/config")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "s3",
                        "s3_bucket": "race-bucket",
                        "s3_region": "us-east-1",
                        "s3_access_key": "AKIA",
                        "secret": "SEC",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cfg_ok.status(), StatusCode::OK);
}

/// follow-up: a request that looks like a same-destination refresh must not decide
/// "same destination" against a config that a concurrent destination change is replacing, and
/// then publish its stale config after that change completes (while a mount is now active).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_stale_same_destination_write_serializes_with_destination_change() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let sync_a = tmp.path().join("sync_a");
    let sync_b = tmp.path().join("sync_b");
    let mnt = tmp.path().join("mnt");
    std::fs::create_dir_all(&sync_a).unwrap();
    std::fs::create_dir_all(&sync_b).unwrap();

    let state = Arc::new(DaemonState::default());
    let app = build_router(state.clone());
    let cfg_req = |dir: &std::path::Path| {
        Request::builder()
            .method("POST")
            .uri("/api/v1/cloud/config")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "provider": "local_sync",
                    "local_sync_folder": dir.to_string_lossy(),
                    "namespace": "TarFS",
                })
                .to_string(),
            ))
            .unwrap()
    };

    // 1. Published config: destination A. Vault unlocked, nothing mounted.
    let r = app.clone().oneshot(cfg_req(&sync_a)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    state.add_vault(mgr);

    // 2. A destination change (A -> B) is mid-write: it holds the config write lock.
    let write_guard = state.cloud_config_write.lock().await;

    // 3. A request that is a same-destination refresh of A arrives now. It must wait for the
    //    in-progress write instead of comparing against (soon stale) A and skipping the gate.
    let stale_refresh = tokio::spawn({
        let app = app.clone();
        let req = cfg_req(&sync_a);
        async move { app.oneshot(req).await.unwrap() }
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        !stale_refresh.is_finished(),
        "config write must be serialized behind the in-progress destination change"
    );

    // 4. The destination change publishes B, and a mount is admitted (mount admission is not
    //    blocked by the config write lock, only by an active destination-change guard).
    {
        let mut cfg = state.cloud_config.lock().unwrap();
        let mut next = cfg.clone().unwrap();
        next.local_sync_folder = Some(sync_b.to_string_lossy().to_string());
        *cfg = Some(next);
    }
    let mresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::OK);

    // 5. The destination change finishes. The queued request now compares against B, sees a
    //    destination change while mounted, and is rejected instead of publishing stale A.
    drop(write_guard);
    let stale_resp = tokio::time::timeout(std::time::Duration::from_secs(5), stale_refresh)
        .await
        .expect("queued config write must complete after the lock is released")
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        state
            .cloud_config
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|c| c.local_sync_folder.clone()),
        Some(sync_b.to_string_lossy().to_string()),
        "stale config must not overwrite the published destination"
    );
    assert_eq!(state.mounts.lock().unwrap().len(), 1);

    // 6. A genuine same-destination refresh (B) is still permitted while mounted.
    let r = app.clone().oneshot(cfg_req(&sync_b)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[cfg(unix)]
#[tokio::test]
async fn test_post_snapshot_zero_reprojection_preserves_inodes_and_default_cache_dir() {
    use std::os::unix::fs::MetadataExt;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let mnt = tmp.path().join("mnt");

    let state = Arc::new(DaemonState::new(tmp.path().join("runtime"), true));
    let app = build_router(state.clone());

    // 1. Init vault omitting `cache_dir` -> daemon auto-defaults cache_dir under runtime_dir
    let iresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": vault_dir.to_string_lossy(),
                        "passphrase": "pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(iresp.status(), StatusCode::OK);

    // 2. Mount main at mnt
    let mresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::OK);

    let file_path = mnt.join("keep.txt");
    std::fs::write(&file_path, b"keep inode").unwrap();
    let ino_before = std::fs::metadata(&file_path).unwrap().ino();

    // 3. Snapshot via REST API -> must refresh .tarfs/ without re-projecting/replacing keep.txt
    let sresp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/snapshot")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"message":"zero reprojection"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sresp.status(), StatusCode::OK);

    let ino_after = std::fs::metadata(&file_path).unwrap().ino();
    assert_eq!(
        ino_before, ino_after,
        "Post-snapshot refresh must preserve user file inodes in mount_point"
    );
    assert!(mnt.join(".tarfs/status.json").exists());
}

#[tokio::test]
async fn test_pre_backup_sync_inspect_and_restore_endpoints() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let mnt = tmp.path().join("mnt");
    let backup_dir = tmp.path().join("backup_dest");
    let restored_dir = tmp.path().join("restored_vault");

    let state = Arc::new(DaemonState::new(tmp.path().join("runtime"), true));
    let app = build_router(state.clone());

    // 1. Init and mount main
    let iresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": vault_dir.to_string_lossy(),
                        "passphrase": "backup-pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(iresp.status(), StatusCode::OK);
    let vid = json_body(iresp).await["data"]["vault_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::OK);

    // 2. Write file directly in mnt without manual sync, then call POST /api/v1/views/main/backup
    std::fs::write(mnt.join("dirty_before_backup.txt"), b"synced before backup").unwrap();
    let bresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/backup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "destination": backup_dir.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bresp.status(), StatusCode::OK);

    // 3. POST /api/v1/vaults/inspect-backup
    let insp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/inspect-backup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "backup_dir": backup_dir.to_string_lossy(),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(insp_resp.status(), StatusCode::OK);
    let insp_body = json_body(insp_resp).await;
    assert_eq!(insp_body["data"]["vault_id"], vid);
    assert!(insp_body["data"]["views"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("main")));
    assert_eq!(insp_body["data"]["has_complete_layer_pairs"], true);

    // 4. POST /api/v1/vaults/restore into a fresh daemon state (since `vid` is active in `state`)
    let state2 = Arc::new(DaemonState::new(tmp.path().join("runtime2"), true));
    let app2 = build_router(state2);
    let rest_resp = app2
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/restore")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "backup_dir": backup_dir.to_string_lossy(),
                        "target_vault_dir": restored_dir.to_string_lossy(),
                        "passphrase": "backup-pass",
                        "unlock_after_restore": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rest_resp.status(), StatusCode::OK);
    let rest_body = json_body(rest_resp).await;
    assert_eq!(rest_body["data"]["vault_id"], vid);
    assert_eq!(rest_body["data"]["unlocked"], true);

    let restored_mgr = tarfs_vfs::VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("verify_cache"),
        "backup-pass",
    )
    .unwrap();
    let restored_main = restored_mgr.open_view("main").unwrap();
    let out = restored_main
        .read("dirty_before_backup.txt", 0, 1024)
        .unwrap();
    assert_eq!(out, b"synced before backup");
}

#[tokio::test]
async fn test_restore_rejects_active_vault_and_prunes_stale_state_on_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let mnt = tmp.path().join("mnt");
    let backup_dir = tmp.path().join("backup_dest");

    let state = Arc::new(DaemonState::new(tmp.path().join("runtime"), true));
    let app = build_router(state.clone());

    let iresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": vault_dir.to_string_lossy(),
                        "passphrase": "pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(iresp.status(), StatusCode::OK);
    let vid = json_body(iresp).await["data"]["vault_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Backup clean initial `main` view
    let mgr = state.get_vault(Some(&vid)).unwrap();
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("clean.txt", b"clean backup").unwrap();
    main.backup(Some(&backup_dir)).unwrap();

    // Create a stale branch and dirty file in vault_dir + cache_dir, and mount `main`
    mgr.clone_view("main", "stale_branch").unwrap();
    mgr.open_view("stale_branch")
        .unwrap()
        .write_full_file("stale.txt", b"stale")
        .unwrap();
    mgr.open_view("stale_branch")
        .unwrap()
        .snapshot("stale snap", false)
        .unwrap();

    let mresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mresp.status(), StatusCode::OK);
    std::fs::write(mnt.join("unsaved_after_backup.txt"), b"should be wiped").unwrap();

    // 1. Restore while vault is unlocked/mounted -> 409 Conflict
    let cresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/restore")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "backup_dir": backup_dir.to_string_lossy(),
                        "target_vault_dir": vault_dir.to_string_lossy(),
                        "passphrase": "pass",
                        "overwrite_allow": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cresp.status(), StatusCode::CONFLICT);

    // 2. Restore with backup_dir == target_vault_dir -> 400 Bad Request
    let same_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/restore")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "backup_dir": backup_dir.to_string_lossy(),
                        "target_vault_dir": backup_dir.to_string_lossy(),
                        "passphrase": "pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(same_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Unmount and lock vault, then overwrite-restore -> 200 OK and stale_branch/WAL pruned
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/views/main/unmount?stash_if_dirty=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/vaults/lock")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::json!({ "vault_id": vid }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let rresp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/restore")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "backup_dir": backup_dir.to_string_lossy(),
                        "target_vault_dir": vault_dir.to_string_lossy(),
                        "passphrase": "pass",
                        "overwrite_allow": true,
                        "unlock_after_restore": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rresp.status(), StatusCode::OK);
    assert!(!vault_dir.join("heads/stale_branch.head.enc").exists());
    assert!(!vault_dir.join("stash").exists());

    let restored_mgr = state.get_vault(Some(&vid)).unwrap();
    let restored_main = restored_mgr.open_view("main").unwrap();
    assert_eq!(restored_main.dirty_count(), 0);
}

#[tokio::test]
async fn test_backup_advances_lease_refreshes_tarfs_and_syncs_other_mounted_view() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    let mnt_main = tmp.path().join("mnt_main");
    let mnt_dev = tmp.path().join("mnt_dev");
    let backup_dir = tmp.path().join("backup_dest");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
        tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir),
    );
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(provider.clone());
    mgr.open_view("main")
        .unwrap()
        .write_full_file("init.txt", b"init")
        .unwrap();
    mgr.open_view("main")
        .unwrap()
        .snapshot("init", false)
        .unwrap();
    mgr.clone_view("main", "dev").unwrap();

    let state = Arc::new(DaemonState::new(tmp.path().join("runtime"), true));
    state.add_vault(mgr.clone());
    let app = build_router(state);

    for (view, mp) in [("main", &mnt_main), ("dev", &mnt_dev)] {
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/views/{view}/mount"))
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "mount_point": mp.to_string_lossy(),
                                "local_only": false,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    std::fs::write(mnt_main.join("main_dirty.txt"), b"main edit").unwrap();
    std::fs::write(mnt_dev.join("dev_dirty.txt"), b"dev edit").unwrap();

    let bresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/backup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "destination": backup_dir.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bresp.status(), StatusCode::OK);
    let bjson = json_body(bresp).await;
    let snap_layer = bjson["data"]["snapshot_taken"]["layer_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. .tarfs/status.json on mnt_main must reflect clean state (dirty_count == 0)
    let status_bytes = std::fs::read(mnt_main.join(".tarfs/status.json")).unwrap();
    let status_json: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_json["dirty_count"], 0);

    // 2. Remote mount lease for `main` must have advanced base_head_id to `snap_layer`
    let leases = provider.list_mounts("main", false).unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].base_head_id, snap_layer);

    // 3. `dev` mount must have been reconciled, auto-snapshotted, and included in `backup_dir`
    assert_eq!(mgr.open_view("dev").unwrap().dirty_count(), 0);
    let dev_status_bytes = std::fs::read(mnt_dev.join(".tarfs/status.json")).unwrap();
    let dev_status_json: serde_json::Value = serde_json::from_slice(&dev_status_bytes).unwrap();
    assert_eq!(dev_status_json["dirty_count"], 0);

    let restored_dir = tmp.path().join("restored_backup");
    tarfs_vfs::VaultManager::restore_backup_to_target(
        &backup_dir,
        &restored_dir,
        mgr.master_key(),
        None,
        false,
    )
    .unwrap();
    let restored_mgr = tarfs_vfs::VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("verify_cache"),
        "pass",
    )
    .unwrap();
    let dev_restored_bytes = restored_mgr
        .open_view("dev")
        .unwrap()
        .read("dev_dirty.txt", 0, 1024)
        .unwrap();
    assert_eq!(dev_restored_bytes, b"dev edit");
}

#[tokio::test]
async fn test_async_restore_holds_vault_lock_guard_against_concurrent_unlock() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let backup_dir = tmp.path().join("backup_dest");
    let target_dir = tmp.path().join("target_vault");

    let mgr = tarfs_vfs::VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "pass",
        None,
    )
    .unwrap();
    let vid = mgr.header.vault_id.clone();
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("a.txt", b"payload").unwrap();
    main.backup(Some(&backup_dir)).unwrap();
    drop(main);
    drop(mgr);

    let state = Arc::new(DaemonState::new(tmp.path().join("runtime"), true));
    let app = build_router(state.clone());

    // 1. Holding `begin_vault_lock(&vid)` (as `api_restore_backup` does across async execution)
    //    must reject concurrent `POST /api/v1/vaults/unlock` for the same `vault_id`.
    let lock_guard = state.begin_vault_lock(&vid).unwrap();
    let uresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/unlock")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vault_dir": vault_dir.to_string_lossy(),
                        "passphrase": "pass",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(uresp.status(), StatusCode::BAD_REQUEST);
    assert!(state.get_vault(Some(&vid)).is_err());
    drop(lock_guard);

    // 2. Async restore (`?async=true`) returns 202 Accepted and completes cleanly
    let rresp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults/restore?async=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "backup_dir": backup_dir.to_string_lossy(),
                        "target_vault_dir": target_dir.to_string_lossy(),
                        "passphrase": "pass",
                        "unlock_after_restore": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rresp.status(), StatusCode::ACCEPTED);
    let tid = json_body(rresp).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    loop {
        let tbody = json_body(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/api/v1/tasks/{tid}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        if tbody["data"]["status"] == "succeeded" {
            break;
        }
        assert_ne!(tbody["data"]["status"], "failed", "{tbody}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(state.get_vault(Some(&vid)).is_ok());
}

#[test]
fn test_restore_backup_request_redacts_secrets_in_debug() {
    let req: tarfsd::state::RestoreBackupRequest = serde_json::from_value(serde_json::json!({
        "backup_dir": "/tmp/bkp",
        "target_vault_dir": "/tmp/dst",
        "passphrase": "super-secret-passphrase",
        "cloud_secret": "super-secret-cloud",
        "oauth_client_secret": "super-secret-oauth",
    }))
    .unwrap();
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("super-secret-passphrase"));
    assert!(!dbg.contains("super-secret-cloud"));
    assert!(!dbg.contains("super-secret-oauth"));
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn test_concurrent_lock_vault_and_unmount_no_lock_inversion() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mnt_main = tmp.path().join("mnt_main");

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr);
    let app = build_router(state.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": mnt_main.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Hold main's handle lock briefly while concurrently running unmount(main) and lock_vault
    let (_, main_handle_arc) = state.get_mount_for_vault(Some(&vid), "main").unwrap().unwrap();
    let hold_task = tokio::task::spawn_blocking(move || {
        let _g = main_handle_arc.lock().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(120));
    });
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;

    let unmount_fut = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/views/main/unmount")
            .body(Body::empty())
            .unwrap(),
    );
    let lock_fut = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/v1/vaults/lock")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "vault_id": vid }).to_string()))
            .unwrap(),
    );

    let (unmount_res, lock_res) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        async { tokio::join!(unmount_fut, lock_fut) },
    )
    .await
    .expect("Concurrent lock_vault and unmount must not deadlock");

    hold_task.await.unwrap();
    assert_eq!(unmount_res.unwrap().status(), StatusCode::OK);
    // lock_vault either failed cleanly (400) if it ran before unmount finished, or succeeded (200) after
    let lock_status = lock_res.unwrap().status();
    assert!(lock_status == StatusCode::OK || lock_status == StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_concurrent_mounts_aliased_nonexistent_parent_paths_reserved() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let base_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
        tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir),
    );
    let slow_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(SlowRemoteProvider {
        inner: base_provider,
        delay: std::time::Duration::from_millis(250),
    });

    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(slow_provider);
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("owner.txt", b"from-main").unwrap();
    main.snapshot("main snap", false).unwrap();
    mgr.clone_view("main", "dev").unwrap();
    let dev = mgr.open_view("dev").unwrap();
    dev.write_full_file("owner.txt", b"from-dev").unwrap();
    dev.snapshot("dev snap", false).unwrap();

    let state = Arc::new(DaemonState::default());
    let vid = state.add_vault(mgr);
    let app = build_router(state.clone());

    // Neither `new_parent` nor `shared` exists yet, and both paths alias to `<tmp>/shared`
    let path_alias_1 = tmp.path().join("new_parent/../shared");
    let path_alias_2 = tmp.path().join("another_missing/../shared");

    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/main/mount?async=true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": path_alias_1.to_string_lossy(),
                        "local_only": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let tid1 = json_body(resp1).await["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/views/dev/mount")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mount_point": path_alias_2.to_string_lossy(),
                        "local_only": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);

    let final_task = loop {
        let tresp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/tasks/{tid1}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let tbody = json_body(tresp).await;
        let st = tbody["data"]["status"].as_str().unwrap().to_string();
        if st == "succeeded" || st == "failed" || st == "cancelled" {
            break tbody["data"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(final_task["status"], "succeeded");
    assert_eq!(
        std::fs::read(tmp.path().join("shared/owner.txt")).unwrap(),
        b"from-main"
    );
    let tracked = state.store.list_mounts().unwrap();
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].vault_id, vid);
    assert_eq!(tracked[0].view_name, "main");
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child already taken").id()
    }

    fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.0.as_mut().and_then(|c| c.stdin.take())
    }

    fn wait_with_timeout(&mut self, timeout: std::time::Duration) -> std::process::ExitStatus {
        let child = self.0.as_mut().expect("child already taken");
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait().expect("try_wait failed") {
                Some(status) => {
                    let _ = self.0.take();
                    return status;
                }
                None => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = self.0.take();
                        panic!("tarfsd child did not exit within {timeout:?}");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            #[cfg(unix)]
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while std::time::Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn wait_for_daemon_ready(port: u16, sock_path: &std::path::Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if sock_path.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!(
        "tarfsd did not become ready on 127.0.0.1:{port} / {sock_path:?} within 5s"
    );
}

#[test]
fn test_tarfsd_exits_cleanly_on_stdin_eof() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    let sock_path = runtime_dir.join("tarfsd.sock");
    let port = free_loopback_port();

    let child = std::process::Command::new(env!("CARGO_BIN_EXE_tarfsd"))
        .arg("--bind")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--runtime-dir")
        .arg(&runtime_dir)
        .arg("--no-tls")
        .arg("--exit-on-stdin-eof")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn tarfsd");
    let mut guard = ChildGuard::new(child);

    wait_for_daemon_ready(port, &sock_path);

    // Closing the parent write end of stdin must trigger clean shutdown.
    let stdin = guard.take_stdin().expect("piped stdin");
    drop(stdin);

    let status = guard.wait_with_timeout(std::time::Duration::from_secs(2));
    assert!(status.success(), "expected exit 0 on stdin EOF, got {status:?}");
    assert!(!sock_path.exists(), "tarfsd.sock should be removed on stdin EOF shutdown");
    assert!(
        std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
        "TCP port {port} should be released after shutdown"
    );
}

#[cfg(unix)]
#[test]
fn test_tarfsd_exits_cleanly_on_sigterm() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    let sock_path = runtime_dir.join("tarfsd.sock");
    let port = free_loopback_port();

    let child = std::process::Command::new(env!("CARGO_BIN_EXE_tarfsd"))
        .arg("--bind")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--runtime-dir")
        .arg(&runtime_dir)
        .arg("--no-tls")
        .arg("--exit-on-stdin-eof")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn tarfsd");
    let mut guard = ChildGuard::new(child);

    wait_for_daemon_ready(port, &sock_path);

    let rc = unsafe { libc::kill(guard.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "SIGTERM failed");

    let status = guard.wait_with_timeout(std::time::Duration::from_secs(2));
    assert!(status.success(), "expected exit 0 on SIGTERM, got {status:?}");
    assert!(!sock_path.exists(), "tarfsd.sock should be removed on SIGTERM shutdown");
    assert!(
        std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
        "TCP port {port} should be released after shutdown"
    );
}
