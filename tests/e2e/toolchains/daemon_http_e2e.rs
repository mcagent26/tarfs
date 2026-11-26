//! Full-stack `tarfsd` HTTP router E2E tests covering `MACOS-BUG-3`, `MACOS-BUG-5`,
//! `MACOS-BUG-7`, `MACOS-BUG-8`, and `MACOS-BUG-10` via `tower::ServiceExt::oneshot`.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use std::fs;
use std::sync::Arc;
use tarfsd::{build_router, DaemonState};
use tower::ServiceExt;

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let req_builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    let req = match body {
        Some(v) => req_builder
            .body(Body::from(serde_json::to_vec(&v).unwrap()))
            .unwrap(),
        None => req_builder.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, json)
}

#[test]
fn test_e2e_daemon_http_mounted_snapshot_split_brain_empty_guard_and_lock() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let cache_dir = tmp.path().join("cache");
        let mount_dir = tmp.path().join("mnt");
        let runtime_dir = tmp.path().join("runtime");
        fs::create_dir_all(&mount_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();

        let state = Arc::new(DaemonState::new(runtime_dir, true));
        let app = build_router(state.clone());

        // 1. Initialize vault via daemon HTTP route.
        let (st, init_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/vaults/init",
            Some(serde_json::json!({
                "vault_dir": vault_dir.to_string_lossy(),
                "cache_dir": cache_dir.to_string_lossy(),
                "passphrase": "daemon-e2e-password"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "init failed: {init_resp}");
        let vault_id = init_resp["data"]["vault_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. Mount view "main" locally.
        let (st, mount_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/mount?vault_id={vault_id}"),
            Some(serde_json::json!({
                "mount_point": mount_dir.to_string_lossy(),
                "local_only": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "mount failed: {mount_resp}");

        // 3. Write files directly into mount_dir, sync, and interleave /status + /views polls (MACOS-BUG-8).
        fs::create_dir_all(mount_dir.join("app")).unwrap();
        fs::write(mount_dir.join("app/hello.txt"), b"hello from mounted daemon e2e\n").unwrap();
        fs::write(mount_dir.join("app/data.bin"), vec![0x5Au8; 32 * 1024]).unwrap();

        let (st, sync_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/sync?vault_id={vault_id}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "sync failed: {sync_resp}");

        for _ in 0..3 {
            let (st_status, _) = send_json(&app, Method::GET, "/api/v1/status", None).await;
            assert_eq!(st_status, StatusCode::OK);
            let (st_views, _) = send_json(
                &app,
                Method::GET,
                &format!("/api/v1/views?vault_id={vault_id}"),
                None,
            )
            .await;
            assert_eq!(st_views, StatusCode::OK);
        }

        // 4. Verify dirty entries are still visible on the mounted view (no split-brain).
        let (st, dirty_resp) = send_json(
            &app,
            Method::GET,
            &format!("/api/v1/views/main/dirty?vault_id={vault_id}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "dirty failed: {dirty_resp}");
        assert!(
            dirty_resp["data"].as_object().map(|m| m.len()).unwrap_or(0) >= 2,
            "expected >= 2 dirty entries after sync + status/views polls: {dirty_resp}"
        );

        // 5. Commit snapshot -> must commit >= 2 files (never empty 2.0K layer).
        let (st, snap_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/snapshot?vault_id={vault_id}"),
            Some(serde_json::json!({
                "message": "daemon e2e snapshot",
                "force": false
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "snapshot failed: {snap_resp}");
        assert!(
            snap_resp["data"]["files_committed"].as_u64().unwrap_or(0) >= 2,
            "expected >= 2 files committed: {snap_resp}"
        );

        // 6. Unforced empty snapshot must be rejected (MACOS-BUG-10), while force=true succeeds.
        let (st_empty, empty_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/snapshot?vault_id={vault_id}"),
            Some(serde_json::json!({
                "message": "should reject empty",
                "force": false
            })),
        )
        .await;
        assert!(
            !st_empty.is_success() || empty_resp["ok"] == false,
            "unforced empty snapshot must fail: status={st_empty}, resp={empty_resp}"
        );

        let (st_forced, forced_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/snapshot?vault_id={vault_id}"),
            Some(serde_json::json!({
                "message": "forced empty snapshot",
                "force": true
            })),
        )
        .await;
        assert_eq!(st_forced, StatusCode::OK, "forced empty snapshot failed: {forced_resp}");

        // 7. Unmount and lock vault (MACOS-BUG-7).
        let (st_unmount, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/unmount?vault_id={vault_id}"),
            None,
        )
        .await;
        assert_eq!(st_unmount, StatusCode::OK);

        let (st_lock, lock_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/vaults/lock",
            Some(serde_json::json!({ "vault_id": vault_id })),
        )
        .await;
        assert_eq!(st_lock, StatusCode::OK, "lock failed: {lock_resp}");

        let (st_list, list_resp) = send_json(&app, Method::GET, "/api/v1/vaults", None).await;
        assert_eq!(st_list, StatusCode::OK);
        assert_eq!(list_resp["data"].as_array().unwrap().len(), 0);
    });
}

#[test]
fn test_e2e_daemon_http_cloud_test_empty_body_and_init_rollback() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let runtime_dir = tmp.path().join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();

        let state = Arc::new(DaemonState::new(runtime_dir, true));
        let app = build_router(state.clone());

        // 1. Configure cloud provider (S3 with dummy local endpoint) via /api/v1/cloud/config.
        let (st_cfg, cfg_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/config",
            Some(serde_json::json!({
                "provider": "s3",
                "s3_bucket": "test-bucket",
                "s3_region": "us-east-1",
                "s3_endpoint": "http://127.0.0.1:9",
                "s3_access_key": "test-key",
                "s3_secret_key": "test-secret"
            })),
        )
        .await;
        assert_eq!(st_cfg, StatusCode::OK, "cloud config failed: {cfg_resp}");

        // 2. Call POST /api/v1/cloud/test with `{}` body (MACOS-BUG-3):
        //    must NOT fail with "Cloud provider kind is not configured".
        let (st_test, test_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/test",
            Some(serde_json::json!({})),
        )
        .await;
        let err_msg = test_resp["error"].as_str().unwrap_or("");
        assert!(
            !err_msg.contains("Cloud provider kind is not configured"),
            "MACOS-BUG-3 regression: {{}} body shadowed state.cloud_config: status={st_test}, resp={test_resp}"
        );

        // 3. Verify `init_vault` cleans up newly created vault_dir on remote failure (MACOS-BUG-5).
        let fail_vault = tmp.path().join("fail_vault");
        let fail_cache = tmp.path().join("fail_cache");
        let (st_init, _init_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/vaults/init",
            Some(serde_json::json!({
                "vault_dir": fail_vault.to_string_lossy(),
                "cache_dir": fail_cache.to_string_lossy(),
                "passphrase": "secret"
            })),
        )
        .await;
        assert!(
            !st_init.is_success(),
            "init_vault with unreachable S3 remote must fail"
        );
        assert!(
            !fail_vault.join("tarfs.vault").exists(),
            "MACOS-BUG-5 regression: failed remote init_vault left tarfs.vault behind"
        );
    });
}

#[derive(Default)]
struct ConcurrentUploadGate {
    expected: usize,
    arrived: usize,
    released: bool,
}

#[derive(Default)]
struct PostUploadGate {
    armed: bool,
    uploaded_layer_id: Option<String>,
    released: bool,
}

struct SlowE2ERemoteProvider {
    inner: Arc<dyn tarfs_vfs::RemoteStorageProvider>,
    delay: std::time::Duration,
    concurrent_gate: Arc<(std::sync::Mutex<ConcurrentUploadGate>, std::sync::Condvar)>,
    post_upload_gate: Arc<(std::sync::Mutex<PostUploadGate>, std::sync::Condvar)>,
}

impl SlowE2ERemoteProvider {
    fn new(inner: Arc<dyn tarfs_vfs::RemoteStorageProvider>, delay: std::time::Duration) -> Self {
        Self {
            inner,
            delay,
            concurrent_gate: Arc::new((
                std::sync::Mutex::new(ConcurrentUploadGate::default()),
                std::sync::Condvar::new(),
            )),
            post_upload_gate: Arc::new((
                std::sync::Mutex::new(PostUploadGate::default()),
                std::sync::Condvar::new(),
            )),
        }
    }

    fn arm_concurrent_gate(&self, expected: usize) {
        let (lock, _) = &*self.concurrent_gate;
        let mut g = lock.lock().unwrap();
        g.expected = expected;
        g.arrived = 0;
        g.released = false;
    }

    fn wait_for_concurrent_uploads(&self, expected: usize, timeout: std::time::Duration) {
        let (lock, cv) = &*self.concurrent_gate;
        let deadline = std::time::Instant::now() + timeout;
        let mut g = lock.lock().unwrap();
        while g.arrived < expected {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for {expected} concurrent uploads (arrived={})",
                g.arrived
            );
            let (next_g, _) = cv.wait_timeout(g, rem).unwrap();
            g = next_g;
        }
    }

    fn release_concurrent_gate(&self) {
        let (lock, cv) = &*self.concurrent_gate;
        let mut g = lock.lock().unwrap();
        g.released = true;
        g.expected = 0;
        cv.notify_all();
    }

    fn arm_post_upload_gate(&self) {
        let (lock, _) = &*self.post_upload_gate;
        let mut g = lock.lock().unwrap();
        g.armed = true;
        g.uploaded_layer_id = None;
        g.released = false;
    }

    fn wait_for_post_upload(&self, timeout: std::time::Duration) -> String {
        let (lock, cv) = &*self.post_upload_gate;
        let deadline = std::time::Instant::now() + timeout;
        let mut g = lock.lock().unwrap();
        while g.uploaded_layer_id.is_none() {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for post-upload gate to reach committed remote layer"
            );
            let (next_g, _) = cv.wait_timeout(g, rem).unwrap();
            g = next_g;
        }
        g.uploaded_layer_id.clone().unwrap()
    }

    fn release_post_upload_gate(&self) {
        let (lock, cv) = &*self.post_upload_gate;
        let mut g = lock.lock().unwrap();
        g.released = true;
        g.armed = false;
        cv.notify_all();
    }
}

impl tarfs_tar::LayerRangeReader for SlowE2ERemoteProvider {
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> anyhow::Result<Vec<u8>> {
        self.inner.read_layer_range(layer_id, offset, len)
    }
}

impl tarfs_vfs::RemoteStorageProvider for SlowE2ERemoteProvider {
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
        // If concurrent upload barrier is armed, hold participating uploads in-flight simultaneously.
        {
            let (lock, cv) = &*self.concurrent_gate;
            let mut g = lock.lock().unwrap();
            if g.expected > 0 && !g.released {
                g.arrived += 1;
                cv.notify_all();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !g.released {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next_g, _) = cv.wait_timeout(g, rem).unwrap();
                    g = next_g;
                }
            }
        }

        for _ in 0..5 {
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            std::thread::sleep(self.delay / 5);
        }
        self.inner
            .upload_layer_stream_with_progress(layer_id, tar_reader, tar_len, idx_bytes, progress)?;

        // If post-upload gate is armed, pause AFTER durable remote layer upload succeeds
        //       and BEFORE returning to `snapshot_with_progress` so cancellation exercises rollback
        //       of an already-uploaded remote layer before head publication.
        {
            let (lock, cv) = &*self.post_upload_gate;
            let mut g = lock.lock().unwrap();
            if g.armed && !g.released {
                g.uploaded_layer_id = Some(layer_id.to_string());
                cv.notify_all();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while !g.released {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next_g, _) = cv.wait_timeout(g, rem).unwrap();
                    g = next_g;
                }
            }
        }
        Ok(())
    }
    fn verify_remote_durability(&self, layer_id: &str) -> anyhow::Result<bool> {
        self.inner.verify_remote_durability(layer_id)
    }
    fn get_view_head(&self, view_name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        std::thread::sleep(self.delay / 2);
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

async fn poll_task_until_terminal(app: &axum::Router, task_id: &str) -> serde_json::Value {
    let deadline = std::time::Duration::from_secs(10);
    let start = std::time::Instant::now();
    let mut last_pct = 0u64;

    loop {
        let (st, tbody) = send_json(app, Method::GET, &format!("/api/v1/tasks/{task_id}"), None).await;
        assert_eq!(st, StatusCode::OK, "failed to poll task {task_id}: {tbody}");
        let data = &tbody["data"];
        let pct = data["progress_pct"].as_u64().unwrap_or(0);
        assert!(
            pct >= last_pct,
            "monotonic progress violated for {task_id}: {pct} < {last_pct}"
        );
        last_pct = pct;
        let last_status = data["status"].as_str().unwrap_or("");
        let last_stage = data["stage"].as_str().unwrap_or("");

        if last_status == "succeeded" || last_status == "failed" || last_status == "cancelled" {
            return data.clone();
        }
        if start.elapsed() > deadline {
            // Best-effort cancellation so a timed-out task is not left running in the background.
            let _ = send_json(
                app,
                Method::POST,
                &format!("/api/v1/tasks/{task_id}/cancel"),
                None,
            )
            .await;
            panic!(
                "Timed out after {deadline:?} waiting for task {task_id} to reach terminal state \
                 (last status={last_status:?}, stage={last_stage:?}, progress_pct={last_pct})"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[test]
fn test_e2e_daemon_async_tasks_mount_snapshot_compact_delete_view_and_cancellation() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let cache_dir = tmp.path().join("cache");
        let remote_dir = tmp.path().join("remote");
        let mount_dir = tmp.path().join("mnt");
        let runtime_dir = tmp.path().join("runtime");
        fs::create_dir_all(&remote_dir).unwrap();
        fs::create_dir_all(&mount_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();

        let base_provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
            tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_dir.clone())
                .with_confirmed_durability(true),
        );
        let slow_provider = Arc::new(SlowE2ERemoteProvider::new(
            base_provider,
            std::time::Duration::from_millis(250),
        ));
        let slow_provider_dyn: Arc<dyn tarfs_vfs::RemoteStorageProvider> = slow_provider.clone();

        let mgr = tarfs_vfs::VaultManager::init_vault(
            vault_dir.clone(),
            cache_dir.clone(),
            "async-e2e-pass",
            None,
        )
        .unwrap();
        mgr.set_remote_provider(slow_provider_dyn);

        // Seed a base snapshot so remote view exists before mounting.
        let view_main = mgr.open_view("main").unwrap();
        view_main
            .write_full_file("seed.txt", b"seed-v1\n")
            .unwrap();
        view_main.snapshot("seed snap", false).unwrap();

        // Also clone a second view `feature` to verify concurrent multi-view async execution.
        let view_feature = mgr.clone_view("main", "feature").unwrap();
        view_feature
            .write_full_file("feature.txt", b"feature-v1\n")
            .unwrap();

        let state = Arc::new(DaemonState::new(runtime_dir, true));
        state.add_vault(mgr.clone());
        let app = build_router(state.clone());

        // 1. Async Mount (`POST /api/v1/views/main/mount?async=true`) -> 202 Accepted while /status stays sub-50ms.
        let (st_mount, mount_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/mount?async=true",
            Some(serde_json::json!({
                "mount_point": mount_dir.to_string_lossy(),
                "local_only": false
            })),
        )
        .await;
        assert_eq!(st_mount, StatusCode::ACCEPTED, "async mount failed: {mount_resp}");
        let mount_tid = mount_resp["data"]["task_id"].as_str().unwrap().to_string();

        let s0 = std::time::Instant::now();
        let (st_status, _) = send_json(&app, Method::GET, "/api/v1/status", None).await;
        assert_eq!(st_status, StatusCode::OK);
        assert!(
            s0.elapsed() < std::time::Duration::from_millis(50),
            "/api/v1/status must remain responsive (<50ms) during slow async mount"
        );

        let mount_done = poll_task_until_terminal(&app, &mount_tid).await;
        assert_eq!(mount_done["status"], "succeeded");
        assert!(mount_dir.join("seed.txt").is_file());

        // 2. Write in mount_dir, sync, and launch async snapshot on `main`, while verifying:
        //    - 409 Conflict on overlapping mutation for `main`
        //    - Concurrent async snapshot on `feature` is simultaneously `running` ()!
        fs::write(mount_dir.join("gen2.txt"), b"mounted-gen2\n").unwrap();
        let (st_sync, _) = send_json(&app, Method::POST, "/api/v1/views/main/sync", None).await;
        assert_eq!(st_sync, StatusCode::OK);

        slow_provider.arm_concurrent_gate(2);

        let (st_snap1, snap1_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/snapshot?async=true",
            Some(serde_json::json!({ "message": "async snap main 1" })),
        )
        .await;
        assert_eq!(st_snap1, StatusCode::ACCEPTED);
        let snap1_tid = snap1_resp["data"]["task_id"].as_str().unwrap().to_string();

        // Overlapping mutation on `main` -> 409 Conflict
        let (st_conflict, conflict_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/compact",
            None,
        )
        .await;
        assert_eq!(st_conflict, StatusCode::CONFLICT);
        assert_eq!(conflict_resp["data"]["active_task_id"], snap1_tid);

        // Concurrent mutation on `feature` -> 202 Accepted (runs in parallel!)
        let (st_feat_snap, feat_snap_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/feature/snapshot?async=true",
            Some(serde_json::json!({ "message": "async snap feature" })),
        )
        .await;
        assert_eq!(st_feat_snap, StatusCode::ACCEPTED);
        let feat_tid = feat_snap_resp["data"]["task_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Wait until BOTH `main` and `feature` uploads have entered `upload_layer_stream_with_progress`,
        //       then verify both tasks report `status == "running"` at the same time before releasing the barrier.
        let sp_wait = slow_provider.clone();
        tokio::task::spawn_blocking(move || {
            sp_wait.wait_for_concurrent_uploads(2, std::time::Duration::from_secs(5));
        })
        .await
        .unwrap();

        let (st_t1, t1_body) =
            send_json(&app, Method::GET, &format!("/api/v1/tasks/{snap1_tid}"), None).await;
        let (st_t2, t2_body) =
            send_json(&app, Method::GET, &format!("/api/v1/tasks/{feat_tid}"), None).await;
        assert_eq!(st_t1, StatusCode::OK);
        assert_eq!(st_t2, StatusCode::OK);
        assert_eq!(
            t1_body["data"]["status"], "running",
            "expected main snapshot task to be actively running at barrier: {t1_body}"
        );
        assert_eq!(
            t2_body["data"]["status"], "running",
            "expected feature snapshot task to be actively running simultaneously at barrier: {t2_body}"
        );

        slow_provider.release_concurrent_gate();

        let snap1_done = poll_task_until_terminal(&app, &snap1_tid).await;
        assert_eq!(snap1_done["status"], "succeeded");
        assert_eq!(snap1_done["progress_pct"], 100);

        let feat_done = poll_task_until_terminal(&app, &feat_tid).await;
        assert_eq!(feat_done["status"], "succeeded");

        // 3. Async Delete View (`DELETE /api/v1/views/feature?async=true`) before full compaction on `main`
        //    (so `feature` no longer pins `main`'s shared base layer under ).
        let (st_del, del_resp) = send_json(
            &app,
            Method::DELETE,
            "/api/v1/views/feature?async=true",
            None,
        )
        .await;
        assert_eq!(st_del, StatusCode::ACCEPTED);
        let del_tid = del_resp["data"]["task_id"].as_str().unwrap().to_string();
        let del_done = poll_task_until_terminal(&app, &del_tid).await;
        assert_eq!(del_done["status"], "succeeded", "delete feature failed: {del_done}");
        assert!(
            !mgr.list_views()
                .unwrap()
                .iter()
                .any(|v| v.view_name == "feature")
        );

        // 4. Async Compaction on mounted `main` (`POST /api/v1/views/main/compact?async=true`),
        //    followed by a post-compaction snapshot on the mounted view (MACOS-BUG-14).
        let (st_compact, compact_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/compact?async=true",
            None,
        )
        .await;
        assert_eq!(st_compact, StatusCode::ACCEPTED);
        let compact_tid = compact_resp["data"]["task_id"]
            .as_str()
            .unwrap()
            .to_string();
        let compact_done = poll_task_until_terminal(&app, &compact_tid).await;
        assert_eq!(compact_done["status"], "succeeded", "compact main failed: {compact_done}");

        // Post-compaction edit + snapshot on the still-mounted view must succeed without head conflict.
        fs::write(mount_dir.join("post_compact.txt"), b"after-compaction\n").unwrap();
        let (st_post_snap, post_snap_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/snapshot?async=true",
            Some(serde_json::json!({ "message": "post compaction snap" })),
        )
        .await;
        assert_eq!(st_post_snap, StatusCode::ACCEPTED);
        let post_tid = post_snap_resp["data"]["task_id"]
            .as_str()
            .unwrap()
            .to_string();
        let post_done = poll_task_until_terminal(&app, &post_tid).await;
        assert_eq!(
            post_done["status"], "succeeded",
            "post-compaction mounted snapshot failed: {post_done}"
        );
        let committed_head = mgr.open_view("main").unwrap().head_layer_id();

        // 5. Cooperative Cancellation at the post-upload boundary ():
        //    Wait until the remote layer has been durably written to `remote_dir/layers/`,
        //    then cancel before head publication, release the gate, and verify:
        //    - unpublished remote `.tar`/`.idx.enc` and local `.tar`/`.idx.enc` are rolled back
        //    - prior committed ViewHead remains readable
        //    - `cancel_me.txt` remains available in the writable view and commits in a later snapshot!
        fs::write(mount_dir.join("cancel_me.txt"), b"will-be-cancelled\n").unwrap();
        slow_provider.arm_post_upload_gate();

        let (st_cancel_snap, cancel_snap_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/snapshot?async=true",
            Some(serde_json::json!({ "message": "cancelled snap" })),
        )
        .await;
        assert_eq!(st_cancel_snap, StatusCode::ACCEPTED);
        let cancel_tid = cancel_snap_resp["data"]["task_id"]
            .as_str()
            .unwrap()
            .to_string();

        let sp_post = slow_provider.clone();
        let uploaded_layer_id = tokio::task::spawn_blocking(move || {
            sp_post.wait_for_post_upload(std::time::Duration::from_secs(5))
        })
        .await
        .unwrap();

        let remote_uploaded_tar = remote_dir
            .join("layers")
            .join(format!("{uploaded_layer_id}.tar"));
        let remote_uploaded_idx = remote_dir
            .join("layers")
            .join(format!("{uploaded_layer_id}.idx.enc"));
        assert!(
            remote_uploaded_tar.exists() && remote_uploaded_idx.exists(),
            "expected remote layer {uploaded_layer_id} to be durably uploaded before cancellation"
        );

        let (st_cancel, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/tasks/{cancel_tid}/cancel"),
            None,
        )
        .await;
        assert_eq!(st_cancel, StatusCode::OK);

        slow_provider.release_post_upload_gate();

        let cancelled_done = poll_task_until_terminal(&app, &cancel_tid).await;
        assert_eq!(cancelled_done["status"], "cancelled");

        // Verify unpublished remote and local layer files were rolled back.
        assert!(
            !remote_uploaded_tar.exists() && !remote_uploaded_idx.exists(),
            "unpublished remote layer {uploaded_layer_id} must be deleted on post-upload cancellation"
        );
        assert!(
            !vault_dir
                .join("layers")
                .join(format!("{uploaded_layer_id}.tar"))
                .exists(),
            "local staged layer {uploaded_layer_id} must be deleted on post-upload cancellation"
        );

        // Verify prior committed ViewHead and data remain intact, and `cancel_me.txt` is still in the writable view.
        let view_after_cancel = mgr.open_view("main").unwrap();
        assert_eq!(
            view_after_cancel.head_layer_id(),
            committed_head,
            "cancelled snapshot must preserve committed ViewHead"
        );
        assert_eq!(
            view_after_cancel.read("post_compact.txt", 0, 64).unwrap(),
            b"after-compaction\n"
        );
        assert_eq!(
            view_after_cancel.read("cancel_me.txt", 0, 64).unwrap(),
            b"will-be-cancelled\n",
            "cancelled file must remain in writable view for subsequent snapshot"
        );

        // Verify `cancel_me.txt` commits cleanly in a later snapshot.
        let (st_later_snap, later_snap_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/snapshot?async=true",
            Some(serde_json::json!({ "message": "commit after cancel" })),
        )
        .await;
        assert_eq!(st_later_snap, StatusCode::ACCEPTED);
        let later_tid = later_snap_resp["data"]["task_id"]
            .as_str()
            .unwrap()
            .to_string();
        let later_done = poll_task_until_terminal(&app, &later_tid).await;
        assert_eq!(later_done["status"], "succeeded");
        assert_ne!(
            mgr.open_view("main").unwrap().head_layer_id(),
            committed_head
        );
    });
}

#[test]
fn test_e2e_multi_client_compaction_across_merge_and_mount_reconcile() {
    use tarfs_vfs::{
        FilesystemRemoteStorageProvider, MountRecord, RemoteStorageProvider, VaultManager,
    };

    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote_reconcile");
    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone()).with_confirmed_durability(true),
    );
    let passphrase = "e2e-reconcile-secret";

    // 1. Client A initializes vault, commits L1, and Client B pulls L1.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("f1.txt", b"v1\n").unwrap();
    let l1 = view_a.snapshot("L1", false).unwrap().layer_id;

    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let _view_b = mgr_b
        .pull_view_from_provider("main", provider.as_ref())
        .unwrap();

    // 2. Client A creates a branch `tickets`, commits on both `main` and `tickets`, and merges `tickets` into `main` (2-parent merge layer).
    view_a.write_full_file("f2.txt", b"v2\n").unwrap();
    let _l2 = view_a.snapshot("L2", false).unwrap().layer_id;

    let tickets_a = mgr_a.clone_view("main", "tickets").unwrap();
    tickets_a
        .write_full_file("ticket.txt", b"ticket-data\n")
        .unwrap();
    let l_ticket = tickets_a.snapshot("L_ticket", false).unwrap().layer_id;

    view_a.write_full_file("f3.txt", b"v3\n").unwrap();
    let _l3 = view_a.snapshot("L3", false).unwrap().layer_id;
    view_a.write_full_file("f4.txt", b"v4\n").unwrap();
    let l4 = view_a.snapshot("L4", false).unwrap().layer_id;

    view_a.merge_from("tickets").unwrap();
    let _l_merge = view_a.snapshot("L_merge", false).unwrap().layer_id;

    // 3. Compact BELOW the 2-parent merge layer (`[l4]` into `l3` directly above branch-pointed `l2`)
    //    while `tickets` is still alive and protected by an active remote mount lease (`MACOS-BUG-19`, `MACOS-BUG-21`):
    //    - Deleting `tickets` while mounted must be rejected.
    //    - Compacting `[l4]` into `l3` must preserve `l2` and `l_ticket`, and re-parent `l_merge`
    //      onto the compacted layer while preserving its second parent `l_ticket`.
    let ticket_lease = MountRecord {
        mount_id: "lease-ticket-1".to_string(),
        client_id: "client-b".to_string(),
        machine_id: Some("mac-b".to_string()),
        session_id: Some("sess-b".to_string()),
        base_head_id: l_ticket.clone(),
        mounted_at: "2026-11-20T00:00:00Z".to_string(),
        expires_at: Some("2099-01-01T00:00:00Z".to_string()),
    };
    provider.register_mount("tickets", &ticket_lease).unwrap();
    assert!(
        mgr_a.delete_view("tickets").is_err(),
        "deleting a view must be rejected while an active remote mount lease references it"
    );

    let reparented_head = mgr_a
        .compact_selected_layers("main", &[l4.clone()])
        .unwrap();
    assert_eq!(
        mgr_a.open_view("main").unwrap().head_layer_id().as_deref(),
        Some(reparented_head.as_str())
    );
    assert!(
        remote_dir
            .join("layers")
            .join(format!("{l_ticket}.tar"))
            .exists(),
        "remote layer {l_ticket} must remain protected while referenced by l_merge and active lease"
    );

    // 4. Release the mount lease, delete `tickets`, and compact across the entire remaining chain including
    //    the re-parented 2-parent merge layer (MACOS-BUG-13, MACOS-BUG-18, MACOS-BUG-19),
    //    and run `cleanup_stale_cache` to prune consolidated Mode B local mirror layers (MACOS-BUG-17).
    provider.remove_mount("tickets", "lease-ticket-1").unwrap();
    mgr_a.delete_view("tickets").unwrap();
    let compacted_id = mgr_a.compact_view("main").unwrap();
    assert!(compacted_id.starts_with("compact_"));
    assert!(
        !remote_dir.join("layers").join(format!("{l1}.tar")).exists(),
        "obsolete remote layer {l1} must be pruned after compaction"
    );
    let _ = mgr_a.cleanup_stale_cache(true).unwrap();

    // 5. Client B (still at L1) reconciles `main` for mount (MACOS-BUG-16 & MACOS-BUG-20):
    //    auto-pulls the compacted head that subsumed L1..L_merge and reads all files!
    let action = mgr_b.reconcile_view_for_mount("main").unwrap();
    assert_eq!(action, "pulled");
    let view_b = mgr_b.open_view("main").unwrap();
    assert_eq!(
        view_b.head_layer_id().as_deref(),
        Some(compacted_id.as_str())
    );
    assert_eq!(view_b.read("f1.txt", 0, 16).unwrap(), b"v1\n");
    assert_eq!(view_b.read("f2.txt", 0, 16).unwrap(), b"v2\n");
    assert_eq!(view_b.read("f3.txt", 0, 16).unwrap(), b"v3\n");
    assert_eq!(
        view_b.read("ticket.txt", 0, 32).unwrap(),
        b"ticket-data\n"
    );

    // 6. Client B commits an offline local-only snapshot (cleanly ahead of remote),
    //    then re-attaches provider and runs `reconcile_view_for_mount("main")` -> auto-pushes (`"pushed"`)!
    let vault_b_dir = mgr_b.vault_dir.clone();
    let cache_b_dir = mgr_b.cache_root.clone();
    drop(view_b);
    drop(mgr_b);
    {
        let mgr_b_offline =
            VaultManager::open_with_passphrase(vault_b_dir.clone(), cache_b_dir.clone(), passphrase)
                .unwrap();
        let view_b_offline = mgr_b_offline.open_view("main").unwrap();
        view_b_offline
            .write_full_file("offline_ahead.txt", b"pushed-on-mount\n")
            .unwrap();
        view_b_offline.snapshot("offline commit B", false).unwrap();
    }
    let mgr_b = VaultManager::open_with_passphrase(vault_b_dir, cache_b_dir, passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let push_action = mgr_b.reconcile_view_for_mount("main").unwrap();
    assert_eq!(push_action, "pushed");

    // Client A pulls Client B's pushed head.
    assert_eq!(mgr_a.reconcile_view_for_mount("main").unwrap(), "pulled");
    let view_a = mgr_a.open_view("main").unwrap();
    assert_eq!(
        view_a.read("offline_ahead.txt", 0, 32).unwrap(),
        b"pushed-on-mount\n"
    );

    // 7. Fail-closed sync gate & diverged detection (MACOS-BUG-20):
    //    Client B commits remotely (`L_remote_b`), while Client A has not pulled `L_remote_b` yet.
    let view_b = mgr_b.open_view("main").unwrap();
    view_b
        .write_full_file("remote_b_next.txt", b"remote-b-ahead\n")
        .unwrap();
    view_b.snapshot("remote B ahead", false).unwrap();

    // Client A (behind remote) tries to take a snapshot or compact without syncing -> blocked by sync gate!
    view_a
        .write_full_file("local_a_unsynced.txt", b"unsynced\n")
        .unwrap();
    let behind_snap_err = view_a
        .snapshot("should fail sync gate", false)
        .expect_err("snapshot while behind remote must be blocked by fail-closed sync gate");
    assert!(
        behind_snap_err.to_string().to_lowercase().contains("behind")
            || behind_snap_err.to_string().to_lowercase().contains("sync")
            || behind_snap_err.to_string().to_lowercase().contains("remote"),
        "unexpected sync gate error: {behind_snap_err:#}"
    );
}

#[test]
fn test_e2e_daemon_dirty_unmount_rejection_encrypted_cow_stash_and_cloud_config_refresh() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let cache_dir = tmp.path().join("cache");
        let mount_dir = tmp.path().join("mnt");
        let runtime_dir = tmp.path().join("runtime");
        fs::create_dir_all(&mount_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();

        let state = Arc::new(DaemonState::new(runtime_dir, true));
        let app = build_router(state.clone());

        // 1. Initialize and mount vault locally.
        let (st, init_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/vaults/init",
            Some(serde_json::json!({
                "vault_dir": vault_dir.to_string_lossy(),
                "cache_dir": cache_dir.to_string_lossy(),
                "passphrase": "stash-e2e-password"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "init failed: {init_resp}");
        let vault_id = init_resp["data"]["vault_id"].as_str().unwrap().to_string();

        let (st_m, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/mount?vault_id={vault_id}"),
            Some(serde_json::json!({
                "mount_point": mount_dir.to_string_lossy(),
                "local_only": true
            })),
        )
        .await;
        assert_eq!(st_m, StatusCode::OK);

        // 2. Write uncommitted file into mount_dir.
        fs::write(mount_dir.join("stashed_note.txt"), b"encrypted-offline-stash\n").unwrap();

        // 3. Unmount WITHOUT `stash_if_dirty=true` must be rejected to prevent data loss (efe17cf).
        let (st_unmount_reject, reject_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/unmount?vault_id={vault_id}"),
            None,
        )
        .await;
        assert!(
            !st_unmount_reject.is_success(),
            "unmount with dirty uncommitted files must fail without stash_if_dirty: {reject_resp}"
        );

        // 4. Unmount WITH `stash_if_dirty=true` seals dirty entries into AEAD-encrypted `stash.tar` + `stash.idx.enc`
        //    and removes plaintext from `mount_dir` (200c273, 46ed2b0).
        let (st_stash, stash_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/unmount?vault_id={vault_id}&stash_if_dirty=true"),
            None,
        )
        .await;
        assert_eq!(st_stash, StatusCode::OK, "stash unmount failed: {stash_resp}");
        assert_eq!(stash_resp["data"]["stashed"], true);
        assert!(
            !mount_dir.join("stashed_note.txt").exists(),
            "plaintext file must be cleared from mount_dir on unmount"
        );
        assert!(cache_dir.join("views/main/stash.tar").exists());
        assert!(cache_dir.join("views/main/stash.idx.enc").exists());

        // 5. Updating `/api/v1/cloud/config` refreshes `remote_provider` on already-unlocked vaults (MACOS-BUG-11).
        let sync_dir = tmp.path().join("sync_dir");
        fs::create_dir_all(&sync_dir).unwrap();
        let (st_cfg, cfg_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/config",
            Some(serde_json::json!({
                "provider": "local_sync",
                "local_sync_folder": sync_dir.to_string_lossy(),
                "namespace": "TarFS"
            })),
        )
        .await;
        assert_eq!(st_cfg, StatusCode::OK, "cloud config failed: {cfg_resp}");
        let mgr_unlocked = state.get_vault(Some(&vault_id)).unwrap();
        assert!(
            mgr_unlocked.remote_provider().is_some(),
            "MACOS-BUG-11: POST /api/v1/cloud/config must refresh remote_provider on unlocked vaults"
        );

        // 6. Lock and re-unlock vault, remount `main`, and verify `stashed_note.txt` is restored from encrypted stash!
        let (st_lock, _) = send_json(
            &app,
            Method::POST,
            "/api/v1/vaults/lock",
            Some(serde_json::json!({ "vault_id": vault_id })),
        )
        .await;
        assert_eq!(st_lock, StatusCode::OK);

        // Clear cloud config before local re-unlock/remount so it doesn't try to hit dummy 127.0.0.1:9.
        *state.cloud_config.lock().unwrap() = None;

        let (st_unlock, unlock_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/vaults/unlock",
            Some(serde_json::json!({
                "vault_dir": vault_dir.to_string_lossy(),
                "cache_dir": cache_dir.to_string_lossy(),
                "passphrase": "stash-e2e-password"
            })),
        )
        .await;
        assert_eq!(st_unlock, StatusCode::OK, "unlock failed: {unlock_resp}");

        let (st_remount, remount_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/views/main/mount",
            Some(serde_json::json!({
                "mount_point": mount_dir.to_string_lossy(),
                "local_only": true
            })),
        )
        .await;
        assert_eq!(st_remount, StatusCode::OK, "remount failed: {remount_resp}");
        assert_eq!(
            fs::read(mount_dir.join("stashed_note.txt")).unwrap(),
            b"encrypted-offline-stash\n",
            "stashed file must be decrypted and projected on remount"
        );
    });
}

#[test]
fn test_e2e_daemon_cloud_reconfiguration_409_gate_and_unmount_all_recovery() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let sync_dir_a = tmp.path().join("sync_a");
        let sync_dir_b = tmp.path().join("sync_b");
        let vault_dir = sync_dir_a.join("TarFS/GateVault");
        let cache_dir = tmp.path().join("cache");
        let mount_dir = tmp.path().join("mnt");
        let runtime_dir = tmp.path().join("runtime");
        fs::create_dir_all(&sync_dir_a).unwrap();
        fs::create_dir_all(&sync_dir_b).unwrap();
        fs::create_dir_all(&mount_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();

        let state = Arc::new(DaemonState::new(runtime_dir, true));
        let app = build_router(state.clone());

        // 1. Configure Mode A (local_sync) and initialize + mount GateVault.
        let (st_cfg, cfg_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/config",
            Some(serde_json::json!({
                "provider": "local_sync",
                "local_sync_folder": sync_dir_a.to_string_lossy(),
                "namespace": "TarFS"
            })),
        )
        .await;
        assert_eq!(st_cfg, StatusCode::OK, "initial cloud config failed: {cfg_resp}");

        let (st_init, init_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/vaults/init",
            Some(serde_json::json!({
                "vault_dir": vault_dir.to_string_lossy(),
                "cache_dir": cache_dir.to_string_lossy(),
                "passphrase": "gate-e2e-password"
            })),
        )
        .await;
        assert_eq!(st_init, StatusCode::OK, "init failed: {init_resp}");
        let vault_id = init_resp["data"]["vault_id"].as_str().unwrap().to_string();

        let (st_mount, mount_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/mount?vault_id={vault_id}"),
            Some(serde_json::json!({
                "mount_point": mount_dir.to_string_lossy(),
                "local_only": false
            })),
        )
        .await;
        assert_eq!(st_mount, StatusCode::OK, "mount failed: {mount_resp}");

        // 2. Attempting to switch to Mode B (s3) or change Mode A sync folder while mounted must return 409 Conflict.
        let (st_s3_conflict, s3_conflict_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/config",
            Some(serde_json::json!({
                "provider": "s3",
                "s3_bucket": "other-bucket",
                "s3_region": "us-east-1",
                "s3_endpoint": "http://127.0.0.1:9",
                "s3_access_key": "k",
                "s3_secret_key": "s"
            })),
        )
        .await;
        assert_eq!(
            st_s3_conflict,
            StatusCode::CONFLICT,
            "switching Mode A -> Mode B while mounted must return 409 Conflict: {s3_conflict_resp}"
        );

        let (st_folder_conflict, folder_conflict_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/config",
            Some(serde_json::json!({
                "provider": "local_sync",
                "local_sync_folder": sync_dir_b.to_string_lossy(),
                "namespace": "TarFS"
            })),
        )
        .await;
        assert_eq!(
            st_folder_conflict,
            StatusCode::CONFLICT,
            "changing Mode A sync folder while mounted must return 409 Conflict: {folder_conflict_resp}"
        );

        // 3. Re-submitting the SAME Mode A target while mounted is permitted (200 OK).
        let (st_same, same_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/config",
            Some(serde_json::json!({
                "provider": "local_sync",
                "local_sync_folder": sync_dir_a.to_string_lossy(),
                "namespace": "TarFS"
            })),
        )
        .await;
        assert_eq!(
            st_same, StatusCode::OK,
            "same-target cloud config update while mounted should succeed: {same_resp}"
        );

        // 4. Unmount all active mounts, then switch to Mode B -> succeeds (200 OK).
        let (st_unmount, unmount_resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/v1/views/main/unmount?vault_id={vault_id}"),
            None,
        )
        .await;
        assert_eq!(st_unmount, StatusCode::OK, "unmount failed: {unmount_resp}");

        let (st_switch_ok, switch_resp) = send_json(
            &app,
            Method::POST,
            "/api/v1/cloud/config",
            Some(serde_json::json!({
                "provider": "s3",
                "s3_bucket": "other-bucket",
                "s3_region": "us-east-1",
                "s3_endpoint": "http://127.0.0.1:9",
                "s3_access_key": "k",
                "s3_secret_key": "s"
            })),
        )
        .await;
        assert_eq!(
            st_switch_ok, StatusCode::OK,
            "reconfiguring cloud provider after unmount must succeed: {switch_resp}"
        );
    });
}
