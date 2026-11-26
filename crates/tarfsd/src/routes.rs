//! Axum HTTP/REST route handlers for `tarfsd`.

use axum::{
    extract::{Extension, Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json},
    routing::{delete, get, post},
    Router,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tarfs_crypto::keychain::{KeychainProvider, SystemKeychain};
use tarfs_mount::{ExtensionActionRequest, LocalMountHandle, MacOsExtensionBridge};
use tarfs_vfs::{ConflictResolution, VaultManager};
use tower_http::cors::CorsLayer;

use crate::state::{
    accepted_json, canonicalize_mount_point, conflict_json, err_json, forbidden_json,
    not_found_json, ok_json, sanitize_rel_path, ApiResponse, AttrQuery, BackupRequest, BrowseQuery,
    CloneViewRequest, CloudConfigRequest, CloudTestRequest, CloudVaultsQuery, DaemonState,
    InitVaultRequest, InspectBackupRequest, LockVaultRequest, MergeRequest, MountViewRequest,
    PruneMountsRequest, ReadQuery, ResolveRequest, RestoreBackupRequest, SnapshotRequest,
    UnlockVaultRequest, VerifyDurabilityRequest,
};
use crate::tasks::{TaskExecStatus, TaskHandle, TaskKind};
use crate::webui::DASHBOARD_HTML;

pub fn build_router(state: Arc<DaemonState>) -> Router {
    let router = Router::new()
        .route("/", get(web_dashboard))
        .route("/api/v1/status", get(api_status))
        .route("/api/v1/vaults", get(api_list_vaults))
        .route("/api/v1/vaults/init", post(api_init_vault))
        .route("/api/v1/vaults/unlock", post(api_unlock_vault))
        .route("/api/v1/vaults/lock", post(api_lock_vault))
        .route("/api/v1/vaults/inspect-backup", post(api_inspect_backup))
        .route("/api/v1/vaults/restore", post(api_restore_backup))
        .route("/api/v1/vault/mounts", get(api_list_vault_mounts))
        .route("/api/v1/vault/mounts/prune", post(api_prune_vault_mounts))
        .route("/api/v1/views", get(api_list_views))
        .route("/api/v1/views/:view", delete(api_delete_view))
        .route("/api/v1/views/clone", post(api_clone_view))
        .route("/api/v1/views/:view/mount", post(api_mount_view))
        .route("/api/v1/views/:view/unmount", post(api_unmount_view))
        .route("/api/v1/views/:view/sync", post(api_sync_mount))
        .route("/api/v1/views/:view/files", get(api_browse_files))
        .route("/api/v1/views/:view/read", get(api_read_file))
        .route("/api/v1/views/:view/attr", get(api_get_attr))
        .route("/api/v1/views/:view/layers", get(api_list_layers))
        .route("/api/v1/views/:view/dirty", get(api_view_dirty))
        .route("/api/v1/views/:view/snapshot", post(api_snapshot))
        .route("/api/v1/views/:view/backup", post(api_backup))
        .route("/api/v1/views/:view/merge", post(api_merge))
        .route("/api/v1/views/:view/conflicts", get(api_conflicts))
        .route("/api/v1/views/:view/resolve", post(api_resolve))
        .route("/api/v1/views/:view/compact", post(api_compact))
        .route("/api/v1/views/:view/resync-head", post(api_resync_head))
        .route("/api/v1/views/:view/recover-as", post(api_recover_as))
        .route("/api/v1/views/:view/discard-detached", post(api_discard_detached))
        .route("/api/v1/vaults/detached", get(api_list_detached))
        .route("/api/v1/mounts/detached", get(api_list_all_detached))
        .route("/api/v1/views/:view/verify-durability", post(api_verify_durability))
        .route("/api/v1/cloud/config", post(api_cloud_config).get(api_get_cloud_config))
        .route("/api/v1/cloud/test", post(api_cloud_test))
        .route("/api/v1/cloud/vaults", get(api_cloud_vaults).post(api_cloud_vaults_post))
        .route("/api/v1/cache/clean", post(api_cache_clean))
        .route("/api/v1/extension/action", post(api_extension_action))
        .route("/api/v1/tasks", get(api_list_tasks))
        .route("/api/v1/tasks/:task_id", get(api_get_task))
        .route("/api/v1/tasks/:task_id/cancel", post(api_cancel_task))
        .layer(CorsLayer::permissive())
        .with_state(state);

    #[cfg(debug_assertions)]
    let router = router.layer(axum::middleware::from_fn(trace_http_requests));

    router
}

#[cfg(debug_assertions)]
async fn trace_http_requests(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    tracing::info!(
        method = %method,
        path = %path,
        status = resp.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "HTTP request"
    );
    resp
}

async fn web_dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

#[derive(Debug, Default, serde::Deserialize)]
struct AsyncQuery {
    #[serde(rename = "async", default)]
    is_async: bool,
}

async fn run_gated_task<F>(
    state: Arc<DaemonState>,
    kind: TaskKind,
    vault_id: Option<String>,
    view_name: Option<String>,
    gate_key: Option<(String, String)>,
    initial_stage: &str,
    is_async: bool,
    work: F,
) -> (StatusCode, Json<ApiResponse<serde_json::Value>>)
where
    F: FnOnce(&TaskHandle, &tarfs_vfs::TaskProgress) -> anyhow::Result<serde_json::Value>
        + Send
        + 'static,
{
    let task = match state.tasks.try_start_task(
        kind,
        vault_id,
        view_name.clone(),
        gate_key,
        initial_stage,
    ) {
        Ok(t) => t,
        Err(active_id) => {
            let target = view_name.as_deref().unwrap_or("vault");
            return conflict_json(
                format!("Another mutating task ({active_id}) is already running for '{target}'"),
                Some(&active_id),
            );
        }
    };

    if is_async {
        let initial_status = task.snapshot();
        tokio::task::spawn_blocking(move || {
            let progress = task.vfs_progress();
            let res = work(&task, &progress);
            let _ = task.finish_result(res);
        });
        accepted_json(initial_status)
    } else {
        let join_res = tokio::task::spawn_blocking(move || {
            let progress = task.vfs_progress();
            let res = work(&task, &progress);
            task.finish_result(res)
        })
        .await;

        match join_res {
            Ok(status) => match status.status {
                TaskExecStatus::Succeeded => {
                    ok_json(status.result.unwrap_or(serde_json::Value::Null))
                }
                _ => err_json(status.error.unwrap_or_else(|| "Task failed".to_string())),
            },
            Err(e) => err_json(format!("Background task panicked: {e}")),
        }
    }
}

async fn api_list_tasks(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    ok_json(state.tasks.list_tasks())
}

async fn api_get_task(
    State(state): State<Arc<DaemonState>>,
    AxumPath(task_id): AxumPath<String>,
) -> impl IntoResponse {
    match state.tasks.get_task(&task_id) {
        Some(status) => ok_json(status),
        None => not_found_json(format!("Task '{task_id}' not found")),
    }
}

async fn api_cancel_task(
    State(state): State<Arc<DaemonState>>,
    AxumPath(task_id): AxumPath<String>,
) -> impl IntoResponse {
    match state.tasks.cancel_task(&task_id) {
        Some(status) => ok_json(status),
        None => not_found_json(format!("Task '{task_id}' not found")),
    }
}

fn check_secure_transport(
    transport: Option<Extension<crate::unix_socket::TransportKind>>,
    headers: &HeaderMap,
    allow_insecure: bool,
    trust_forwarded: bool,
) -> bool {
    if allow_insecure {
        return true;
    }
    // Requests received over local Unix domain socket or native TLS (HTTPS) cannot be spoofed over plain TCP
    if matches!(
        transport,
        Some(Extension(
            crate::unix_socket::TransportKind::Unix | crate::unix_socket::TransportKind::Https
        ))
    ) {
        return true;
    }
    // Only trust X-Forwarded-Proto if reverse-proxy forwarding is explicitly enabled
    if trust_forwarded {
        if let Some(proto) = headers.get("X-Forwarded-Proto") {
            if proto == "https" {
                return true;
            }
        }
    }
    false
}

async fn api_status(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr_res = state.get_vault(q.vault_id.as_deref());
    let mount_snapshot: std::collections::HashMap<String, Arc<std::sync::Mutex<LocalMountHandle>>> = {
        state.mounts.lock().unwrap().clone()
    };

    if let Ok(mgr) = mgr_res {
        let mut view_summaries = Vec::new();
        if q.vault_id.is_some() {
            let vid = mgr.header.vault_id.clone();
            let views = mgr.list_views_local().unwrap_or_default();
            for vh in views {
                let (dirty_count, conflict_count) = match mgr.get_open_view(&vh.view_name) {
                    Some(v) => (
                        v.try_dirty_count().unwrap_or(0),
                        v.try_conflict_count().unwrap_or(0),
                    ),
                    None => (0, 0),
                };
                let key = DaemonState::mount_key(&vid, &vh.view_name);
                let mount_path = mount_snapshot.get(&key).and_then(|m| {
                    m.try_lock()
                        .ok()
                        .map(|h| h.mount_point.to_string_lossy().to_string())
                });
                view_summaries.push(serde_json::json!({
                    "vault_id": vid,
                    "view_name": vh.view_name,
                    "head_layer_id": vh.head_layer_id,
                    "updated_at": vh.updated_at,
                    "dirty_count": dirty_count,
                    "conflict_count": conflict_count,
                    "mount_point": mount_path,
                    "mount_backend": mount_path.as_ref().map(|_| "projection"),
                }));
            }
        } else {
            let mut unlocked_pairs: Vec<(String, Arc<VaultManager>)> = {
                let vaults = state.vaults.lock().unwrap();
                vaults
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            };
            unlocked_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            for (vid, vm) in unlocked_pairs {
                let views = vm.list_views_local().unwrap_or_default();
                for vh in views {
                    let (dirty_count, conflict_count) = match vm.get_open_view(&vh.view_name) {
                        Some(v) => (
                            v.try_dirty_count().unwrap_or(0),
                            v.try_conflict_count().unwrap_or(0),
                        ),
                        None => (0, 0),
                    };
                    let key = DaemonState::mount_key(&vid, &vh.view_name);
                    let mount_path = mount_snapshot.get(&key).and_then(|m| {
                        m.try_lock()
                            .ok()
                            .map(|h| h.mount_point.to_string_lossy().to_string())
                    });
                    view_summaries.push(serde_json::json!({
                        "vault_id": vid,
                        "view_name": vh.view_name,
                        "head_layer_id": vh.head_layer_id,
                        "updated_at": vh.updated_at,
                        "dirty_count": dirty_count,
                        "conflict_count": conflict_count,
                        "mount_point": mount_path,
                        "mount_backend": mount_path.as_ref().map(|_| "projection"),
                    }));
                }
            }
        }
        ok_json(serde_json::json!({
            "unlocked": true,
            "vault_id": mgr.header.vault_id,
            "vault_dir": mgr.vault_dir,
            "cache_root": mgr.cache_root,
            "stream_mode": mgr.is_stream_mode(),
            "has_remote_provider": mgr.has_remote_provider(),
            "supported_mount_backends": ["projection"],
            "all_unlocked_vaults": state.list_vault_ids(),
            "views": view_summaries,
        }))
    } else {
        ok_json(serde_json::json!({
            "unlocked": false,
            "supported_mount_backends": ["projection"],
            "all_unlocked_vaults": state.list_vault_ids(),
            "views": [],
        }))
    }
}

async fn api_list_vaults(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    let vaults = state.vaults.lock().unwrap();
    let def = state.default_vault.lock().unwrap();
    let mut list = Vec::new();
    for (vid, mgr) in vaults.iter() {
        list.push(serde_json::json!({
            "vault_id": vid,
            "vault_dir": mgr.vault_dir,
            "cache_root": mgr.cache_root,
            "is_default": def.as_deref() == Some(vid),
        }));
    }
    ok_json(list)
}

async fn api_init_vault(
    State(state): State<Arc<DaemonState>>,
    transport: Option<Extension<crate::unix_socket::TransportKind>>,
    headers: HeaderMap,
    Json(req): Json<InitVaultRequest>,
) -> impl IntoResponse {
    if !check_secure_transport(
        transport,
        &headers,
        state.allow_insecure_http,
        state.trust_forwarded_headers,
    ) {
        return forbidden_json("Insecure HTTP rejected: vault credentials must be submitted over a trusted HTTPS loopback origin or local Unix socket");
    }

    let sys_kc = SystemKeychain::platform_default();
    let kc_opt = if req.enroll_apple_passwords.unwrap_or(false) {
        Some((
            "apple-passwords",
            "apple_passwords",
            &sys_kc as &dyn KeychainProvider,
        ))
    } else {
        None
    };

    let vault_path = PathBuf::from(&req.vault_dir);
    let cache_path = state.resolve_cache_dir(&vault_path, req.cache_dir.as_deref());
    if vault_path.join("tarfs.vault").exists() {
        return err_json(format!(
            "A vault already exists at '{}'. Unlock it instead or choose a different directory.",
            vault_path.display()
        ));
    }
    let vault_existed = vault_path.exists();
    let cache_existed = cache_path.exists();

    match VaultManager::init_vault(
        vault_path.clone(),
        cache_path.clone(),
        &req.passphrase,
        kc_opt,
    ) {
        Ok(mgr) => {
            if let Err(e) = configure_vault_remote(
                &state,
                &mgr,
                req.remote_dir.as_deref(),
                req.cloud.as_ref(),
                req.cloud_secret.as_deref(),
                req.oauth_client_secret.as_deref(),
                req.stream_buffer_mb,
                true,
            ) {
                if !vault_existed {
                    let _ = std::fs::remove_dir_all(&vault_path);
                }
                if !cache_existed {
                    let _ = std::fs::remove_dir_all(&cache_path);
                }
                return err_json(e);
            }
            if req.stream_mode.unwrap_or(false) {
                if let Err(e) = mgr.validate_stream_mode() {
                    if !vault_existed {
                        let _ = std::fs::remove_dir_all(&vault_path);
                    }
                    if !cache_existed {
                        let _ = std::fs::remove_dir_all(&cache_path);
                    }
                    return err_json(e);
                }
                mgr.set_stream_mode(true);
            }
            let vid = state.add_vault(mgr);
            ok_json(serde_json::json!({ "vault_id": vid }))
        }
        Err(e) => err_json(e),
    }
}

pub(crate) fn resolve_remote_provider(
    state: &DaemonState,
    vault_dir: &Path,
    remote_dir: Option<&str>,
    cloud_opt: Option<&tarfs_cloud::CloudProviderConfig>,
    cloud_secret: Option<&str>,
    oauth_client_secret: Option<&str>,
    stream_buffer_mb: Option<usize>,
) -> anyhow::Result<Option<Arc<dyn tarfs_vfs::RemoteStorageProvider>>> {
    if let Some(rdir) = remote_dir {
        let remote_path = PathBuf::from(rdir);
        if canonicalize_mount_point(vault_dir) == canonicalize_mount_point(&remote_path) {
            anyhow::bail!(
                "remote_dir ({}) and vault_dir ({}) must be distinct directories",
                remote_path.display(),
                vault_dir.display()
            );
        }
        let buffer_size = stream_buffer_mb.unwrap_or(2).saturating_mul(1024 * 1024);
        let provider: Arc<dyn tarfs_vfs::RemoteStorageProvider> = Arc::new(
            tarfs_vfs::FilesystemRemoteStorageProvider::new(remote_path)
                .with_buffer_size(buffer_size),
        );
        return Ok(Some(provider));
    }

    // Read the config generation *before* the config snapshot so a lazily built OAuth manager is
    // only cached if no config write was published in between ().
    let cfg_gen_before = state
        .cloud_config_gen
        .load(std::sync::atomic::Ordering::SeqCst);
    let state_cfg = state.cloud_config.lock().unwrap().clone();
    let cfg_opt = cloud_opt.cloned().or(state_cfg);
    if let Some(mut cfg) = cfg_opt {
        if cfg
            .vault_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            if let Some(name) = vault_dir.file_name().and_then(|n| n.to_str()) {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    cfg.vault_name = Some(trimmed.to_string());
                }
            }
        }
        if let Some(mb) = stream_buffer_mb {
            cfg.stream_buffer_mb = Some(mb);
        }
        let state_sec = state
            .cloud_secret
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| z.as_str().to_string());
        let secret_ref = cloud_secret.or(state_sec.as_deref());
        let state_client_sec = state
            .cloud_client_secret
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| z.as_str().to_string());
        let client_sec_ref = oauth_client_secret.or(state_client_sec.as_deref());
        let transport = state.cloud_transport.lock().unwrap().clone();
        let use_shared_auth = cloud_opt.is_none()
            && cloud_secret.is_none()
            && oauth_client_secret.is_none()
            && matches!(
                cfg.provider,
                Some(tarfs_cloud::CloudProviderKind::Gdrive | tarfs_cloud::CloudProviderKind::Onedrive)
            );
        let shared_auth = if use_shared_auth {
            let existing = state.oauth_manager.lock().unwrap().clone();
            if existing.is_some() {
                existing
            } else if let Ok(mgr) =
                tarfs_cloud::resolve_oauth_manager_for_config(&cfg, secret_ref, client_sec_ref)
            {
            {
                // Check-and-install under the `oauth_manager` lock; config writers bump
                // `cloud_config_gen` while holding the same lock, so a manager derived from a
                // superseded config can never overwrite the published one.
                let mut slot = state.oauth_manager.lock().unwrap();
                if slot.is_none()
                    && state
                        .cloud_config_gen
                        .load(std::sync::atomic::Ordering::SeqCst)
                        == cfg_gen_before
                {
                    *slot = Some(mgr.clone());
                }
            }
                Some(mgr)
            } else {
                None
            }
        } else {
            None
        };
        let provider = tarfs_cloud::build_remote_provider_with_auth(
            &cfg,
            secret_ref,
            client_sec_ref,
            shared_auth.as_ref(),
            transport,
        )?;
        return Ok(Some(provider));
    }
    Ok(None)
}

fn configure_vault_remote(
    state: &DaemonState,
    mgr: &VaultManager,
    remote_dir: Option<&str>,
    cloud_opt: Option<&tarfs_cloud::CloudProviderConfig>,
    cloud_secret: Option<&str>,
    oauth_client_secret: Option<&str>,
    stream_buffer_mb: Option<usize>,
    sync_initial_head: bool,
) -> anyhow::Result<()> {
    if let Some(provider) = resolve_remote_provider(
        state,
        &mgr.vault_dir,
        remote_dir,
        cloud_opt,
        cloud_secret,
        oauth_client_secret,
        stream_buffer_mb,
    )? {
        mgr.set_remote_provider(provider.clone());
        if sync_initial_head {
            tarfs_cloud::sync_vault_header_to_provider(&mgr.vault_dir, provider.as_ref())?;
            let _ = mgr.sync_view_head_to_provider("main", provider.as_ref());
        }
    }
    Ok(())
}

async fn api_unlock_vault(
    State(state): State<Arc<DaemonState>>,
    Query(aq): Query<AsyncQuery>,
    transport: Option<Extension<crate::unix_socket::TransportKind>>,
    headers: HeaderMap,
    Json(req): Json<UnlockVaultRequest>,
) -> impl IntoResponse {
    let use_kc = req.use_keychain.unwrap_or(false);
    if !use_kc
        && !check_secure_transport(
            transport,
            &headers,
            state.allow_insecure_http,
            state.trust_forwarded_headers,
        )
    {
        return forbidden_json("Insecure HTTP rejected: vault credentials must be submitted over a trusted HTTPS loopback origin or local Unix socket");
    }

    let vault_dir = PathBuf::from(&req.vault_dir);
    let gate_key = (
        "__unlock__".to_string(),
        vault_dir.to_string_lossy().to_string(),
    );
    let state_clone = Arc::clone(&state);

    run_gated_task(
        state,
        TaskKind::Unlock,
        None,
        None,
        Some(gate_key),
        "Unlocking vault…",
        aq.is_async,
        move |task, progress| {
            progress.check_cancelled("Vault unlock")?;
            task.set_running(15, "Connecting remote provider…");
            let provider_opt = resolve_remote_provider(
                &state_clone,
                &vault_dir,
                req.remote_dir.as_deref(),
                req.cloud.as_ref(),
                req.cloud_secret.as_deref(),
                req.oauth_client_secret.as_deref(),
                req.stream_buffer_mb,
            )?;
            progress.check_cancelled("Vault unlock")?;
            if let Some(ref provider) = provider_opt {
                task.set_running(40, "Bootstrapping vault header from remote…");
                tarfs_cloud::bootstrap_vault_header_from_provider(&vault_dir, provider.as_ref())?;
            }
            progress.check_cancelled("Vault unlock")?;
            task.set_running(65, "Deriving vault key…");

            let cache_path = state_clone.resolve_cache_dir(&vault_dir, req.cache_dir.as_deref());
            let mgr = if use_kc {
                let kc = SystemKeychain::platform_default();
                VaultManager::open_with_keychain(
                    vault_dir,
                    cache_path,
                    None,
                    &kc,
                )?
            } else {
                let pass = req.passphrase.unwrap_or_default();
                VaultManager::open_with_passphrase(
                    vault_dir,
                    cache_path,
                    &pass,
                )?
            };

            if let Some(provider) = provider_opt {
                mgr.set_remote_provider_deferred_cleanup(provider.clone());
                let mgr_bg = mgr.clone();
                std::thread::spawn(move || {
                    let _ = mgr_bg.cleanup_stale_mounts(provider.as_ref());
                });
            }
            if req.stream_mode.unwrap_or(false) {
                mgr.validate_stream_mode()?;
                mgr.set_stream_mode(true);
            }
            let vid = state_clone.try_add_vault(mgr)?;
            Ok(serde_json::json!({ "vault_id": vid }))
        },
    )
    .await
}

async fn api_lock_vault(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<LockVaultRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    // Exclude concurrent mounts for this vault; any in-flight mount has either finished
    // inserting its handle (visible below) or is rejected until the lock completes.
    let _lock_guard = match state.begin_vault_lock(&mgr.header.vault_id) {
        Ok(g) => g,
        Err(e) => return conflict_json(format!("{e:#}"), None),
    };
    let mount_snapshot: Vec<Arc<std::sync::Mutex<LocalMountHandle>>> = {
        let mounts = state.mounts.lock().unwrap();
        mounts.values().cloned().collect()
    };
    for m in mount_snapshot {
        let h = m.lock().unwrap();
        if h.view.vault_dir == mgr.vault_dir {
            return err_json(format!(
                "Cannot lock vault '{}' while view '{}' is still mounted; unmount first",
                mgr.header.vault_id, h.view.view_name
            ));
        }
    }
    match state.remove_vault(&mgr.header.vault_id) {
        Ok(()) => ok_json(serde_json::json!({
            "vault_id": mgr.header.vault_id,
            "locked": true,
        })),
        Err(e) => err_json(e),
    }
}

async fn api_list_views(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    match mgr.list_views() {
        Ok(views) => ok_json(views),
        Err(e) => err_json(e),
    }
}

async fn api_clone_view(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<CloneViewRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    match mgr.clone_view_from(
        &req.source_view,
        &req.new_view,
        req.from_layer_id.as_deref(),
    ) {
        Ok(v) => ok_json(serde_json::json!({
            "view_name": v.view_name,
            "head_layer_id": v.head_layer_id(),
        })),
        Err(e) => err_json(e),
    }
}

async fn api_mount_view(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(aq): Query<AsyncQuery>,
    Json(req): Json<MountViewRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };

    let requested_backend = req
        .mount_backend
        .clone()
        .unwrap_or_else(|| "projection".to_string());
    if matches!(requested_backend.as_str(), "fskit" | "fileprovider") {
        return err_json(format!(
            "Mount backend '{requested_backend}' is not available in this build; only 'projection' is currently supported."
        ));
    }
    if requested_backend != "projection" {
        return err_json(format!("Unsupported mount_backend '{requested_backend}'"));
    }

    let target_mount_point = PathBuf::from(&req.mount_point);
    let target_canon = canonicalize_mount_point(&target_mount_point);
    let vault_id = mgr.header.vault_id.clone();
    let mount_key = DaemonState::mount_key(&vault_id, &view_name);

    // Hold a vault lifecycle guard from here through mount-handle insertion so that
    // `api_lock_vault` cannot snapshot/remove the vault while this mount is in flight.
    let mount_guard = match state.begin_vault_mount(&vault_id, &mgr) {
        Ok(g) => g,
        Err(e) => return conflict_json(format!("{e:#}"), None),
    };

    // Atomically reserve mount-point identity before any handle inspection,
    // reconciliation, or projection so concurrent mounts for different views cannot race.
    let reservation = match state.try_reserve_mount_point(&target_mount_point) {
        Ok(r) => r,
        Err(e) => return err_json(e),
    };

    // Snapshot map entries under state.mounts, then release state.mounts before
    // inspecting individual handle mutexes to prevent lock inversion with unmount.
    let mount_snapshot: Vec<(String, Arc<std::sync::Mutex<LocalMountHandle>>)> = {
        let mounts = state.mounts.lock().unwrap();
        if mounts.contains_key(&mount_key) {
            return err_json(format!(
                "View '{view_name}' on vault '{vault_id}' is already mounted"
            ));
        }
        mounts
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect()
    };
    for (_k, m) in mount_snapshot {
        let h = m.lock().unwrap();
        if canonicalize_mount_point(&h.mount_point) == target_canon {
            return err_json(format!(
                "Mount point '{}' is already in use by an active mount",
                req.mount_point
            ));
        }
    }

    let state_clone = Arc::clone(&state);
    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();
    let vid_for_task = vault_id.clone();

    run_gated_task(
        state,
        TaskKind::Mount,
        Some(vid_for_task),
        Some(view_for_task),
        Some(gate_key),
        "Preparing mount…",
        aq.is_async,
        move |task, progress| {
            let _reservation = reservation;
            let _mount_guard = mount_guard;
            progress.check_cancelled("Mount")?;
            if !req.local_only.unwrap_or(false) {
                task.set_running(5, "Reconciling view with remote…");
                mgr.reconcile_view_for_mount_with_progress(&view_name, Some(progress))?;
            }
            progress.check_cancelled("Mount")?;
            task.set_running(80, "Opening view and projecting files…");

            let view = mgr.open_view(&view_name)?;
            let is_virtual = matches!(requested_backend.as_str(), "fskit" | "fileprovider");
            view.set_chunk_cache_enabled(is_virtual);
            let is_mode_a = mgr.remote_provider().is_some_and(|p| {
                p.provider_name() == "filesystem" || !p.confirms_cloud_durability()
            });
            // Skip duplicate LayerCache writes for Mode A and LocalMountHandle ("projection").
            view.set_bypass_cache_for_local_tar(is_mode_a || !is_virtual);

            let mode = if req.read_only.unwrap_or(false) {
                tarfs_mount::MountMode::ReadOnly
            } else if req.local_only.unwrap_or(false) {
                tarfs_mount::MountMode::LocalWritable
            } else {
                tarfs_mount::MountMode::Writable
            };

            let mut handle = LocalMountHandle::mount_with_mode(
                view,
                target_mount_point.clone(),
                mode,
                None,
                None,
            )?;

            progress.check_cancelled("Mount").inspect_err(|_| {
                let _ = handle.release_mount();
            })?;

            {
                let mut mounts = state_clone.mounts.lock().unwrap();
                if mounts.contains_key(&mount_key) {
                    drop(mounts);
                    let _ = handle.release_mount();
                    return Err(anyhow::anyhow!(
                        "View '{view_name}' on vault '{vault_id}' is already mounted"
                    ));
                }
                mounts.insert(mount_key.clone(), Arc::new(std::sync::Mutex::new(handle)));
            }

            let rec = crate::store::TrackedMountRecord {
                vault_id: vault_id.clone(),
                view_name: view_name.clone(),
                vault_dir: mgr.vault_dir.to_string_lossy().to_string(),
                cache_dir: mgr.cache_root.to_string_lossy().to_string(),
                mount_point: req.mount_point.clone(),
                mount_backend: requested_backend.clone(),
                read_only: req.read_only.unwrap_or(false),
                updated_at: String::new(),
            };
            if let Err(e) = state_clone.store.upsert_mount(&rec) {
                let removed = state_clone.mounts.lock().unwrap().remove(&mount_key);
                if let Some(m) = removed {
                    let _ = m.lock().unwrap().release_mount();
                }
                return Err(anyhow::anyhow!(
                    "Failed to persist tracked mount in state.db: {e:#}"
                ));
            }

            Ok(serde_json::json!({
                "view_name": view_name,
                "mount_point": req.mount_point,
                "requested_backend": requested_backend,
                "active_backend": "projection",
            }))
        },
    )
    .await
}

#[derive(Debug, Default, serde::Deserialize)]
struct UnmountQuery {
    vault_id: Option<String>,
    stash_if_dirty: Option<bool>,
    #[serde(rename = "async", default)]
    is_async: bool,
}

async fn api_unmount_view(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<UnmountQuery>,
) -> impl IntoResponse {
    let (mount_key, mount_arc) = match state.get_mount_for_vault(q.vault_id.as_deref(), &view_name) {
        Ok(Some(found)) => found,
        Ok(None) => return err_json(format!("View '{view_name}' is not currently mounted")),
        Err(e) => return err_json(e),
    };

    let resolved_vault_id = mount_key
        .split_once(':')
        .map(|(vid, _)| vid.to_string())
        .unwrap_or_default();
    let gate_key = (!resolved_vault_id.is_empty()).then(|| (resolved_vault_id.clone(), view_name.clone()));
    let vid_opt = (!resolved_vault_id.is_empty()).then(|| resolved_vault_id.clone());
    let state_clone = Arc::clone(&state);
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::Unmount,
        vid_opt,
        Some(view_for_task),
        gate_key,
        "Unmounting view…",
        q.is_async,
        move |task, progress| {
            progress.check_cancelled("Unmount")?;
            let mut handle = mount_arc.lock().unwrap();
            let mount_point = handle.mount_point.to_string_lossy().to_string();

            let mut stashed_count = 0usize;
            handle.view.set_chunk_cache_enabled(false);
            if handle.mode != tarfs_mount::MountMode::ReadOnly {
                task.set_running(25, "Reconciling mount directory…");
                handle
                    .sync_from_mount_dir()
                    .map_err(|e| anyhow::anyhow!("Reconciliation failed prior to unmount: {e:#}"))?;
                let dirty = handle.view.dirty_count();
                if dirty > 0 {
                    if q.stash_if_dirty.unwrap_or(false) {
                        stashed_count = handle.view.seal_dirty_to_stash().map_err(|e| {
                            anyhow::anyhow!("Failed to encrypt local stash before unmount: {e:#}")
                        })?;
                    } else {
                        return Err(anyhow::anyhow!(
                            "Cannot unmount view '{view_name}' while it has {dirty} uncommitted dirty item(s); snapshot and push to remote first"
                        ));
                    }
                }
            }

            progress.check_cancelled("Unmount")?;
            task.set_running(70, "Releasing mount lease…");
            // S5: Retryable unmount cleanup: keep daemon's mount entry until lease removal succeeds.
            handle
                .release_mount()
                .map_err(|e| anyhow::anyhow!("Failed to unmount view '{view_name}': {e:#}"))?;
            // Release handle mutex before locking state.mounts.
            drop(handle);

            // Unmount succeeded, now remove from active daemon map and update state.db
            {
                let mut mounts = state_clone.mounts.lock().unwrap();
                mounts.remove(&mount_key);
            }
            if stashed_count == 0 && !resolved_vault_id.is_empty() {
                let _ = state_clone.store.remove_mount(&resolved_vault_id, &view_name);
            }

            Ok(serde_json::json!({
                "view_name": view_name,
                "mount_point": mount_point,
                "unmounted": true,
                "stashed": stashed_count > 0,
                "stashed_count": stashed_count,
            }))
        },
    )
    .await
}

async fn api_sync_mount(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let (mount_key, handle_arc) = match state.get_mount_for_vault(q.vault_id.as_deref(), &view_name) {
        Ok(Some(found)) => found,
        Ok(None) => return err_json(format!("View '{view_name}' is not currently mounted")),
        Err(e) => return err_json(e),
    };
    let resolved_vault_id = mount_key
        .split_once(':')
        .map(|(vid, _)| vid.to_string())
        .unwrap_or_default();
    let gate_key = (!resolved_vault_id.is_empty()).then(|| (resolved_vault_id.clone(), view_name.clone()));
    let vid_opt = (!resolved_vault_id.is_empty()).then(|| resolved_vault_id.clone());
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::Sync,
        vid_opt,
        Some(view_for_task),
        gate_key,
        "Syncing mount directory…",
        q.is_async,
        move |task, progress| {
            progress.check_cancelled("Sync")?;
            task.set_running(30, "Reconciling mount directory…");
            let handle = handle_arc.lock().unwrap();
            handle.sync_from_mount_dir()?;
            Ok(serde_json::json!({
                "synced": true,
                "dirty_count": handle.view.dirty_count(),
                "conflict_count": handle.view.conflicts().len(),
            }))
        },
    )
    .await
}

fn vfs_attr_to_json(attr: &tarfs_vfs::VfsAttr) -> serde_json::Value {
    let mut val = serde_json::to_value(attr).unwrap_or_default();
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "is_dir".to_string(),
            serde_json::Value::Bool(attr.kind == tarfs_vfs::EntryKind::Directory),
        );
    }
    val
}

async fn api_browse_files(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let raw_dir = q.path.unwrap_or_default();
    let safe_dir = match sanitize_rel_path(&raw_dir) {
        Ok(p) => p,
        Err(e) => return err_json(format!("Invalid path: {e}")),
    };
    match view.readdir(&safe_dir) {
        Ok(entries) => {
            let mapped: Vec<serde_json::Value> = entries.iter().map(vfs_attr_to_json).collect();
            ok_json(mapped)
        }
        Err(e) => err_json(e),
    }
}

async fn api_read_file(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<ReadQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e).into_response(),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e).into_response(),
    };
    let safe_path = match sanitize_rel_path(&q.path) {
        Ok(p) => p,
        Err(e) => return err_json(format!("Invalid path: {e}")).into_response(),
    };
    let offset = q.offset.unwrap_or(0);
    let size = q.size.unwrap_or(64 * 1024).min(16 * 1024 * 1024);
    match view.read(&safe_path, offset, size) {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"chunk.bin\"",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => err_json(e).into_response(),
    }
}

async fn api_get_attr(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<AttrQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e).into_response(),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e).into_response(),
    };
    let safe_path = match sanitize_rel_path(&q.path) {
        Ok(p) => p,
        Err(e) => return err_json(format!("Invalid path: {e}")).into_response(),
    };
    match view.getattr(&safe_path) {
        Ok(attr) => ok_json(vfs_attr_to_json(&attr)).into_response(),
        Err(e) => err_json(e).into_response(),
    }
}

async fn api_list_layers(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    match mgr.list_layers_for_view_summary(&view_name) {
        Ok(layers) => ok_json(layers),
        Err(e) => err_json(e),
    }
}

async fn api_view_dirty(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    if let Ok(Some((_, m))) = state.get_mount_for_vault(Some(&mgr.header.vault_id), &view_name) {
        let dirty = m.lock().unwrap().view.dirty_entries();
        return ok_json(dirty);
    }
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let dirty = view.dirty_entries();
    ok_json(dirty)
}

async fn api_snapshot(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(aq): Query<AsyncQuery>,
    Json(req): Json<SnapshotRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let vault_id = mgr.header.vault_id.clone();
    let mount_opt = state
        .get_mount_for_vault(Some(&vault_id), &view_name)
        .ok()
        .flatten()
        .map(|(_, m)| m);

    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::Snapshot,
        Some(vault_id),
        Some(view_for_task),
        Some(gate_key),
        "Preparing snapshot…",
        aq.is_async,
        move |task, progress| {
            progress.check_cancelled("Snapshot")?;
            let view = if let Some(ref m) = mount_opt {
                task.set_running(5, "Reconciling mount directory…");
                let handle = m.lock().unwrap();
                // Fail closed if reconciliation before snapshot encounters an error
                handle
                    .sync_from_mount_dir()
                    .map_err(|e| anyhow::anyhow!("Reconciliation failed prior to snapshot: {e:#}"))?;
                handle.view.clone()
            } else {
                mgr.open_view(&view_name)?
            };

            progress.check_cancelled("Snapshot")?;
            let msg = req
                .message
                .unwrap_or_else(|| "Manual snapshot".to_string());
            let force = req.force.unwrap_or(false);
            let non_blocking = req.non_blocking.unwrap_or(false);

            let report = if non_blocking {
                view.snapshot_nonblocking_with_progress(
                    &msg,
                    force,
                    std::time::Duration::from_secs(10),
                    Some(progress),
                )?
            } else {
                view.snapshot_with_progress(&msg, force, Some(progress))?
            };

            if let Some(ref m) = mount_opt {
                let mut handle = m.lock().unwrap();
                if let Err(e) = handle.advance_remote_lease_head(&report.layer_id) {
                    tracing::warn!("Failed to advance remote mount lease after snapshot: {e:#}");
                }
                if let Err(e) = handle.refresh_virtual_tarfs_dir() {
                    tracing::warn!("Failed to refresh virtual .tarfs/ dir after snapshot: {e:#}");
                }
            }
            if let Some(provider) = mgr.remote_provider() {
                let _ = mgr.prune_subsumed_heads(&view_name, provider.as_ref());
            }

            Ok(serde_json::to_value(report)?)
        },
    )
    .await
}

async fn api_backup(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(aq): Query<AsyncQuery>,
    Json(req): Json<BackupRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let vault_id = mgr.header.vault_id.clone();
    let mount_opt = state
        .get_mount_for_vault(Some(&vault_id), &view_name)
        .ok()
        .flatten()
        .map(|(_, m)| m);

    // When exporting a whole-vault backup (`destination.is_some()`), snapshot any other
    // active mounts in the same vault so their directories are reconciled before `view.backup()`.
    let other_mounts: Vec<Arc<std::sync::Mutex<LocalMountHandle>>> = if req.destination.is_some() {
        let prefix = format!("{vault_id}:");
        let self_key = DaemonState::mount_key(&vault_id, &view_name);
        state
            .mounts
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) && **k != self_key)
            .map(|(_, v)| Arc::clone(v))
            .collect()
    } else {
        Vec::new()
    };

    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::Backup,
        Some(vault_id),
        Some(view_for_task),
        Some(gate_key),
        "Creating backup…",
        aq.is_async,
        move |task, progress| {
            progress.check_cancelled("Backup")?;
            let view = if let Some(ref m) = mount_opt {
                task.set_running(5, "Reconciling mount directory before backup…");
                let handle = m.lock().unwrap();
                handle
                    .sync_from_mount_dir()
                    .map_err(|e| anyhow::anyhow!("Reconciliation failed prior to backup: {e:#}"))?;
                handle.view.clone()
            } else {
                mgr.open_view(&view_name)?
            };

            for other_arc in &other_mounts {
                progress.check_cancelled("Backup")?;
                let mut other = other_arc.lock().unwrap();
                if other.mode != tarfs_mount::MountMode::ReadOnly {
                    other.sync_from_mount_dir().map_err(|e| {
                        anyhow::anyhow!(
                            "Reconciliation failed for mounted view '{}' prior to backup: {e:#}",
                            other.view.view_name
                        )
                    })?;
                    if other.view.dirty_count() > 0 {
                        let other_snap = other.view.snapshot_with_progress(
                            "Auto-snapshot before backup",
                            false,
                            Some(progress),
                        )?;
                        if let Err(e) = other.advance_remote_lease_head(&other_snap.layer_id) {
                            tracing::warn!(
                                "Failed to advance remote mount lease for '{}' after backup snapshot: {e:#}",
                                other.view.view_name
                            );
                        }
                        if let Err(e) = other.refresh_virtual_tarfs_dir() {
                            tracing::warn!(
                                "Failed to refresh virtual .tarfs/ dir for '{}' after backup snapshot: {e:#}",
                                other.view.view_name
                            );
                        }
                        if let Some(provider) = mgr.remote_provider() {
                            let _ = mgr.prune_subsumed_heads(
                                &other.view.view_name,
                                provider.as_ref(),
                            );
                        }
                    }
                }
            }

            progress.check_cancelled("Backup")?;
            task.set_running(20, "Exporting encrypted backup…");
            let dest = req.destination.map(PathBuf::from);
            let report = view.backup(dest.as_deref())?;

            if let Some(ref snap) = report.snapshot_taken {
                if let Some(ref m) = mount_opt {
                    let mut handle = m.lock().unwrap();
                    if let Err(e) = handle.advance_remote_lease_head(&snap.layer_id) {
                        tracing::warn!("Failed to advance remote mount lease after backup snapshot: {e:#}");
                    }
                    if let Err(e) = handle.refresh_virtual_tarfs_dir() {
                        tracing::warn!("Failed to refresh virtual .tarfs/ dir after backup snapshot: {e:#}");
                    }
                }
                if let Some(provider) = mgr.remote_provider() {
                    let _ = mgr.prune_subsumed_heads(&view_name, provider.as_ref());
                }
            }

            Ok(serde_json::to_value(report)?)
        },
    )
    .await
}

async fn api_inspect_backup(
    Json(req): Json<InspectBackupRequest>,
) -> impl IntoResponse {
    let backup_dir = PathBuf::from(&req.backup_dir);
    match tokio::task::spawn_blocking(move || VaultManager::inspect_backup(&backup_dir)).await {
        Ok(Ok(report)) => ok_json(report),
        Ok(Err(e)) => err_json(e),
        Err(e) => err_json(format!("Backup inspection task panicked: {e}")),
    }
}

async fn api_restore_backup(
    State(state): State<Arc<DaemonState>>,
    Query(aq): Query<AsyncQuery>,
    transport: Option<Extension<crate::unix_socket::TransportKind>>,
    headers: HeaderMap,
    Json(mut req): Json<RestoreBackupRequest>,
) -> impl IntoResponse {
    let use_kc = req.use_keychain.unwrap_or(false);
    if (!use_kc || req.cloud_secret.is_some() || req.oauth_client_secret.is_some())
        && !check_secure_transport(
            transport,
            &headers,
            state.allow_insecure_http,
            state.trust_forwarded_headers,
        )
    {
        return forbidden_json("Insecure HTTP rejected: vault credentials must be submitted over a trusted HTTPS loopback origin or local Unix socket");
    }

    let backup_dir = PathBuf::from(&req.backup_dir);
    let target_vault_dir = PathBuf::from(&req.target_vault_dir);
    let canon_backup = canonicalize_mount_point(&backup_dir);
    let canon_target = canonicalize_mount_point(&target_vault_dir);
    if canon_backup == canon_target {
        return err_json("Backup directory and target vault directory must be different");
    }

    let header = match tarfs_crypto::VaultHeader::load_from_file(&backup_dir.join("tarfs.vault")) {
        Ok(h) => h,
        Err(e) => return err_json(format!("Failed to load backup vault header: {e:#}")),
    };

    // Hold a vault lock guard across the entire restore lifecycle (including async
    // execution) so concurrent mounts/locks/restores for `header.vault_id` are serialized,
    // and re-verify `state.vaults` and `state.mounts` inside the worker closure before writing
    // or registering the restored manager.
    let lock_guard = match state.begin_vault_lock(&header.vault_id) {
        Ok(g) => g,
        Err(e) => return conflict_json(format!("{e:#}"), None),
    };

    let check_restore_conflicts = |st: &DaemonState, vid: &str, target: &Path| -> anyhow::Result<()> {
        {
            let vaults = st.vaults.lock().unwrap();
            if vaults.contains_key(vid)
                || vaults
                    .values()
                    .any(|m| canonicalize_mount_point(&m.vault_dir) == target)
            {
                return Err(anyhow::anyhow!(
                    "Vault '{}' or target directory '{}' is currently unlocked in tarfsd; lock and unmount it before restoring",
                    vid,
                    target.display()
                ));
            }
        }
        let mount_snapshot: Vec<(String, Arc<std::sync::Mutex<LocalMountHandle>>)> = {
            st.mounts
                .lock()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect()
        };
        let vid_prefix = format!("{vid}:");
        for (k, m) in mount_snapshot {
            let dir_match = canonicalize_mount_point(&m.lock().unwrap().view.vault_dir) == target;
            if k.starts_with(&vid_prefix) || dir_match {
                return Err(anyhow::anyhow!(
                    "Vault '{}' or target directory '{}' has an active mount; unmount and lock it before restoring",
                    vid,
                    target.display()
                ));
            }
        }
        Ok(())
    };

    if let Err(e) = check_restore_conflicts(&state, &header.vault_id, &canon_target) {
        return conflict_json(format!("{e:#}"), None);
    }

    let passphrase_opt = req.passphrase.take().map(zeroize::Zeroizing::new);
    let cloud_secret_opt = req.cloud_secret.take().map(zeroize::Zeroizing::new);
    let oauth_secret_opt = req.oauth_client_secret.take().map(zeroize::Zeroizing::new);
    let cloud_cfg = req.cloud.clone();
    let remote_dir = req.remote_dir.clone();
    let cache_dir_arg = req.cache_dir.clone();
    let overwrite_allow = req.overwrite_allow.unwrap_or(false);
    let publish_to_remote = req.publish_to_remote.unwrap_or(false);
    let unlock_after_restore = req.unlock_after_restore.unwrap_or(true);
    let stream_buffer_mb = req.stream_buffer_mb;

    let gate_key = (
        "__restore__".to_string(),
        canon_target.to_string_lossy().to_string(),
    );
    let state_clone = Arc::clone(&state);

    run_gated_task(
        state,
        TaskKind::Restore,
        Some(header.vault_id.clone()),
        None,
        Some(gate_key),
        "Restoring verified backup…",
        aq.is_async,
        move |task, progress| {
            let _lock_guard = lock_guard;
            progress.check_cancelled("Restore")?;
            check_restore_conflicts(&state_clone, &header.vault_id, &canon_target)?;
            task.set_running(15, "Unlocking backup vault master key…");
            let master_key = if use_kc {
                let kc = SystemKeychain::platform_default();
                header.unlock_with_keychain(None, &kc)?
            } else {
                let pass = passphrase_opt
                    .as_ref()
                    .map(|p| p.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Passphrase is required unless use_keychain=true"))?;
                header.unlock_with_passphrase(pass)?
            };

            progress.check_cancelled("Restore")?;
            let provider_opt = if publish_to_remote {
                task.set_running(30, "Connecting remote storage provider…");
                resolve_remote_provider(
                    &state_clone,
                    &target_vault_dir,
                    remote_dir.as_deref(),
                    cloud_cfg.as_ref(),
                    cloud_secret_opt.as_deref().map(|s| s.as_str()),
                    oauth_secret_opt.as_deref().map(|s| s.as_str()),
                    stream_buffer_mb,
                )?
            } else {
                None
            };

            progress.check_cancelled("Restore")?;
            task.set_running(50, "Verifying and restoring backup layers…");
            let report = VaultManager::restore_backup_to_target(
                &backup_dir,
                &target_vault_dir,
                &master_key,
                provider_opt.as_deref(),
                overwrite_allow,
            )?;

            let cache_path = state_clone
                .resolve_cache_dir(&target_vault_dir, cache_dir_arg.as_deref());
            if overwrite_allow {
                let stale_views_cache = cache_path.join("views");
                if stale_views_cache.exists() {
                    std::fs::remove_dir_all(&stale_views_cache)?;
                }
            }

            let mut unlocked = false;
            if unlock_after_restore {
                task.set_running(85, "Unlocking restored vault in tarfsd…");
                check_restore_conflicts(&state_clone, &header.vault_id, &canon_target)?;
                let mgr = if use_kc {
                    let kc = SystemKeychain::platform_default();
                    VaultManager::open_with_keychain(
                        target_vault_dir,
                        cache_path,
                        None,
                        &kc,
                    )?
                } else {
                    let pass = passphrase_opt
                        .as_ref()
                        .map(|p| p.as_str())
                        .unwrap_or_default();
                    VaultManager::open_with_passphrase(
                        target_vault_dir,
                        cache_path,
                        pass,
                    )?
                };
                if let Some(provider) = provider_opt {
                    mgr.set_remote_provider_deferred_cleanup(provider);
                }
                state_clone.add_vault(mgr);
                unlocked = true;
            }

            Ok(serde_json::json!({
                "vault_id": report.vault_id,
                "target_vault_dir": report.target_vault_dir,
                "restored_views": report.restored_views,
                "restored_layers": report.restored_layers,
                "published_to_remote": report.published_to_remote,
                "unlocked": unlocked,
            }))
        },
    )
    .await
}

async fn api_merge(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(aq): Query<AsyncQuery>,
    Json(req): Json<MergeRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    if let Some(ref strat) = req.conflict_strategy {
        if !matches!(
            strat.to_lowercase().as_str(),
            "local" | "cloud" | "incoming" | "both" | "newer" | "manual"
        ) {
            return err_json(format!("Unknown conflict strategy: '{strat}'"));
        }
    }
    if !req.all_siblings.unwrap_or(false) && req.head.is_none() && req.source_view.is_none() {
        return err_json("Specify 'source_view', 'head', or 'all_siblings' to merge");
    }

    let vault_id = mgr.header.vault_id.clone();
    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();
    let state_clone = Arc::clone(&state);

    run_gated_task(
        state,
        TaskKind::Merge,
        Some(vault_id.clone()),
        Some(view_for_task),
        Some(gate_key),
        "Preparing 3-way merge…",
        aq.is_async,
        move |task, progress| {
            progress.check_cancelled("Merge")?;
            let view = mgr.open_view(&view_name)?;

            let report = if req.all_siblings.unwrap_or(false) {
                task.set_running(15, "Refreshing remote sibling tips…");
                if let Some(provider) = mgr.remote_provider() {
                    mgr.refresh_remote_tips_for_view(&view, &view_name, provider.as_ref())
                        .map_err(|e| {
                            anyhow::anyhow!("Failed to refresh remote tips before merge: {e:#}")
                        })?;
                }
                progress.check_cancelled("Merge")?;
                task.set_running(50, "Merging sibling tips…");
                let reports = view.merge_sibling_tips()?;
                reports
                    .last()
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("No sibling tips found to merge"))?
            } else if let Some(ref h) = req.head {
                task.set_running(40, "Merging head…");
                view.merge_from_head(h, req.source_view.as_deref())?
            } else if let Some(ref src) = req.source_view {
                task.set_running(40, "Merging source view…");
                view.merge_from(src)?
            } else {
                return Err(anyhow::anyhow!(
                    "Specify 'source_view', 'head', or 'all_siblings' to merge"
                ));
            };

            if let Some(ref strat) = req.conflict_strategy {
                task.set_running(80, "Applying conflict resolution strategy…");
                match strat.to_lowercase().as_str() {
                    "local" => {
                        for path in &report.conflict_paths {
                            let _ = view.resolve_conflict(path, ConflictResolution::Local);
                        }
                    }
                    "cloud" | "incoming" => {
                        for path in &report.conflict_paths {
                            let _ = view.resolve_conflict(path, ConflictResolution::Incoming);
                        }
                    }
                    "both" => {
                        for path in &report.conflict_paths {
                            let _ = view.resolve_conflict(path, ConflictResolution::Both);
                        }
                    }
                    "newer" => {
                        for c in view.conflicts() {
                            let local_mtime =
                                c.local_entry.as_ref().map(|e| e.mtime_sec).unwrap_or(0);
                            let inc_mtime =
                                c.incoming_entry.as_ref().map(|e| e.mtime_sec).unwrap_or(0);
                            let choice = if inc_mtime >= local_mtime {
                                ConflictResolution::Incoming
                            } else {
                                ConflictResolution::Local
                            };
                            let _ = view.resolve_conflict(&c.path, choice);
                        }
                    }
                    "manual" => {}
                    other => {
                        return Err(anyhow::anyhow!("Unknown conflict strategy: '{other}'"));
                    }
                }
            }

            if let Some((_, m)) = state_clone
                .get_mount_for_vault(Some(&vault_id), &view_name)
                .ok()
                .flatten()
            {
                let handle = m.lock().unwrap();
                if let Err(e) = handle.project_vfs_to_mount_dir() {
                    tracing::warn!("Failed to project VFS to mount dir after resolve: {e:#}");
                }
            }

            Ok(serde_json::to_value(report)?)
        },
    )
    .await
}

async fn api_conflicts(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    ok_json(view.conflicts())
}

async fn api_resolve(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Json(req): Json<ResolveRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    match view.resolve_conflict(&req.path, req.strategy) {
        Ok(()) => {
            if let Some((_, m)) = state
                .get_mount_for_vault(Some(&mgr.header.vault_id), &view_name)
                .ok()
                .flatten()
            {
                let handle = m.lock().unwrap();
                if let Err(e) = handle.project_vfs_to_mount_dir() {
                    tracing::warn!("Failed to project VFS to mount dir after resolve: {e:#}");
                }
            }
            ok_json(serde_json::json!({
                "resolved": req.path,
                "remaining_conflicts": view.conflicts().len(),
            }))
        }
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Default, serde::Deserialize)]
struct CompactRequest {
    #[serde(default)]
    layer_ids: Vec<String>,
    vault_id: Option<String>,
}

async fn api_compact(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
    body: Option<Json<CompactRequest>>,
) -> impl IntoResponse {
    let body_vault_id = body.as_ref().and_then(|b| b.vault_id.as_deref());
    let mgr = match state.get_vault(q.vault_id.as_deref().or(body_vault_id)) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let vault_id = mgr.header.vault_id.clone();
    let mount_opt = state
        .get_mount_for_vault(Some(&vault_id), &view_name)
        .ok()
        .flatten()
        .map(|(_, m)| m);

    let layer_ids = body.map(|Json(req)| req.layer_ids).unwrap_or_default();
    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::Compact,
        Some(vault_id),
        Some(view_for_task),
        Some(gate_key),
        "Preparing compaction…",
        q.is_async,
        move |task, progress| {
            progress.check_cancelled("Compaction")?;
            if let Some(ref m) = mount_opt {
                task.set_running(5, "Reconciling mount directory…");
                let handle = m.lock().unwrap();
                handle
                    .sync_from_mount_dir()
                    .map_err(|e| anyhow::anyhow!("Reconciliation failed prior to compaction: {e:#}"))?;
                if handle.view.dirty_count() > 0 {
                    return Err(anyhow::anyhow!(
                        "Cannot compact view '{view_name}' while it has uncommitted CoW files"
                    ));
                }
            }

            let new_layer_id = if !layer_ids.is_empty() {
                mgr.compact_selected_layers_with_progress(
                    &view_name,
                    &layer_ids,
                    Some(progress),
                )?
            } else {
                mgr.compact_view_with_progress(&view_name, Some(progress))?
            };

            if let Some(ref m) = mount_opt {
                if let Ok(fresh_view) = mgr.open_view(&view_name) {
                    let mut handle = m.lock().unwrap();
                    handle.view = fresh_view;
                    if let Err(e) = handle.advance_remote_lease_head(&new_layer_id) {
                        tracing::warn!(
                            "Failed to advance remote mount lease after compaction: {e:#}"
                        );
                    }
                }
            }
            if let Some(provider) = mgr.remote_provider() {
                let _ = mgr.prune_subsumed_heads(&view_name, provider.as_ref());
                if let Err(e) =
                    mgr.prune_unreferenced_remote_layers(std::slice::from_ref(&new_layer_id))
                {
                    tracing::warn!(
                        "Post-compaction remote layer GC skipped after lease advance: {e:#}"
                    );
                }
            }

            Ok(serde_json::json!({
                "view_name": view_name,
                "compacted_layer_id": new_layer_id,
            }))
        },
    )
    .await
}

async fn api_delete_view(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let vault_id = mgr.header.vault_id.clone();
    let is_mounted = state
        .get_mount_for_vault(Some(&vault_id), &view_name)
        .ok()
        .flatten()
        .is_some();
    if is_mounted {
        return err_json(format!(
            "Cannot delete view '{view_name}' while it is mounted; unmount it first"
        ));
    }

    let state_clone = Arc::clone(&state);
    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::DeleteView,
        Some(vault_id.clone()),
        Some(view_for_task),
        Some(gate_key),
        "Deleting view…",
        q.is_async,
        move |_task, progress| {
            progress.check_cancelled("Delete view")?;
            mgr.delete_view_with_progress(&view_name, Some(progress))?;
            let _ = state_clone.store.remove_mount(&vault_id, &view_name);
            Ok(serde_json::json!({
                "deleted": true,
                "view_name": view_name,
            }))
        },
    )
    .await
}

async fn api_resync_head(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let vault_id = mgr.header.vault_id.clone();
    if let Ok(Some(_)) = state.get_mount_for_vault(Some(&vault_id), &view_name) {
        return err_json(format!(
            "Cannot resync head for '{view_name}' while it is mounted; unmount first"
        ));
    }

    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::ResyncHead,
        Some(vault_id),
        Some(view_for_task),
        Some(gate_key),
        "Resyncing view head from remote…",
        q.is_async,
        move |_task, progress| {
            progress.check_cancelled("Resync head")?;
            mgr.resync_view_head_from_remote_with_progress(&view_name, Some(progress))?;
            Ok(serde_json::json!({
                "view_name": view_name,
                "resynced": true,
            }))
        },
    )
    .await
}

async fn api_list_detached(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let all = match mgr.list_detached_views() {
        Ok(list) => list,
        Err(e) => return err_json(e),
    };
    let mounts = state.mounts.lock().unwrap();
    let filtered: Vec<_> = all
        .into_iter()
        .filter(|d| {
            let key = DaemonState::mount_key(&mgr.header.vault_id, &d.view_name);
            !mounts.contains_key(&key)
        })
        .collect();
    ok_json(filtered)
}

#[derive(Debug, serde::Deserialize)]
struct RecoverAsRequest {
    new_view: String,
    mount_point: Option<String>,
    vault_id: Option<String>,
}

async fn api_recover_as(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(aq): Query<AsyncQuery>,
    Json(req): Json<RecoverAsRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let vault_id = mgr.header.vault_id.clone();
    if let Ok(Some(_)) = state.get_mount_for_vault(Some(&vault_id), &view_name) {
        return err_json(format!(
            "View '{view_name}' is currently mounted; unmount first"
        ));
    }

    let state_clone = Arc::clone(&state);
    let gate_key = (vault_id.clone(), view_name.clone());
    let view_for_task = view_name.clone();

    run_gated_task(
        state,
        TaskKind::RecoverAs,
        Some(vault_id.clone()),
        Some(view_for_task),
        Some(gate_key),
        "Recovering detached mount…",
        aq.is_async,
        move |task, progress| {
            progress.check_cancelled("Recover detached view")?;
            if let Some(ref mp_str) = req.mount_point {
                let mp = PathBuf::from(mp_str);
                if mp.exists() {
                    if let Ok(src_view) = mgr.open_view(&view_name) {
                        task.set_running(25, "Reconciling leftover mount directory…");
                        let handle = LocalMountHandle::new(src_view, mp);
                        handle.sync_from_mount_dir().map_err(|e| {
                            anyhow::anyhow!("Failed to reconcile leftover mount dir: {e:#}")
                        })?;
                    }
                }
            }
            progress.check_cancelled("Recover detached view")?;
            task.set_running(65, "Saving detached state as new view…");
            let layer_id = mgr.save_detached_as_new_view(&view_name, &req.new_view)?;
            let _ = state_clone.store.remove_mount(&vault_id, &view_name);
            if let Some(ref mp_str) = req.mount_point {
                let mp = PathBuf::from(mp_str);
                if mp.exists() {
                    if let Ok(entries) = std::fs::read_dir(&mp) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if p.is_dir() {
                                let _ = std::fs::remove_dir_all(&p);
                            } else {
                                let _ = std::fs::remove_file(&p);
                            }
                        }
                    }
                }
            }
            Ok(serde_json::json!({
                "source_view": view_name,
                "new_view": req.new_view,
                "layer_id": layer_id,
            }))
        },
    )
    .await
}

#[derive(Debug, Default, serde::Deserialize)]
struct DiscardDetachedRequest {
    mount_point: Option<String>,
    vault_id: Option<String>,
}

async fn api_discard_detached(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    body: Option<Json<DiscardDetachedRequest>>,
) -> impl IntoResponse {
    let vid = body.as_ref().and_then(|b| b.vault_id.as_deref());
    let mgr = match state.get_vault(vid) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    if let Ok(Some(_)) = state.get_mount_for_vault(Some(&mgr.header.vault_id), &view_name) {
        return err_json(format!(
            "Cannot discard '{view_name}' while it is mounted; unmount first"
        ));
    }
    if let Err(e) = mgr.discard_detached_view(&view_name) {
        return err_json(e);
    }
    let _ = state.store.remove_mount(&mgr.header.vault_id, &view_name);
    if let Some(Json(req)) = body {
        if let Some(ref mp_str) = req.mount_point {
            let mp = PathBuf::from(mp_str);
            if mp.exists() {
                if let Ok(entries) = std::fs::read_dir(&mp) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            let _ = std::fs::remove_dir_all(&p);
                        } else {
                            let _ = std::fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }
    ok_json(serde_json::json!({
        "view_name": view_name,
        "discarded": true,
    }))
}

async fn api_list_all_detached(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    let tracked = match state.store.list_mounts() {
        Ok(list) => list,
        Err(e) => return err_json(e),
    };
    let mounts_guard = state.mounts.lock().unwrap();
    let vaults_guard = state.vaults.lock().unwrap();

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for rec in tracked {
        let key = DaemonState::mount_key(&rec.vault_id, &rec.view_name);
        if mounts_guard.contains_key(&key) {
            continue;
        }
        seen.insert(key);
        let mp_path = PathBuf::from(&rec.mount_point);
        let has_leftover_files = mp_path.exists()
            && std::fs::read_dir(&mp_path)
                .map(|mut d| d.next().is_some())
                .unwrap_or(false);
        let mut dirty_count = 0usize;
        let mut has_stash = false;
        let mut remote_head_missing = false;
        let mut reason = if has_leftover_files {
            "leftover mount directory".to_string()
        } else {
            "unclean unmount".to_string()
        };
        let is_unlocked = vaults_guard.contains_key(&rec.vault_id);
        if let Some(mgr) = vaults_guard.get(&rec.vault_id) {
            if let Ok(detached_list) = mgr.list_detached_views() {
                if let Some(d) = detached_list.into_iter().find(|x| x.view_name == rec.view_name) {
                    dirty_count = d.dirty_count;
                    has_stash = d.has_stash;
                    remote_head_missing = d.remote_head_missing;
                    reason = d.reason;
                }
            }
        }
        out.push(serde_json::json!({
            "vault_id": rec.vault_id,
            "vault_dir": rec.vault_dir,
            "cache_dir": rec.cache_dir,
            "view_name": rec.view_name,
            "mount_point": rec.mount_point,
            "mount_backend": if rec.mount_backend == "projection" {
                rec.mount_backend.as_str()
            } else {
                "projection"
            },
            "read_only": rec.read_only,
            "locked": !is_unlocked,
            "has_leftover_files": has_leftover_files,
            "dirty_count": dirty_count,
            "has_stash": has_stash,
            "remote_head_missing": remote_head_missing,
            "reason": reason,
        }));
    }

    for (vid, mgr) in vaults_guard.iter() {
        if let Ok(detached_list) = mgr.list_detached_views() {
            for d in detached_list {
                let key = DaemonState::mount_key(vid, &d.view_name);
                if mounts_guard.contains_key(&key) || seen.contains(&key) {
                    continue;
                }
                seen.insert(key);
                out.push(serde_json::json!({
                    "vault_id": vid,
                    "vault_dir": mgr.vault_dir.to_string_lossy().to_string(),
                    "cache_dir": mgr.cache_root.to_string_lossy().to_string(),
                    "view_name": d.view_name,
                    "mount_point": serde_json::Value::Null,
                    "mount_backend": "projection",
                    "read_only": false,
                    "locked": false,
                    "has_leftover_files": false,
                    "dirty_count": d.dirty_count,
                    "has_stash": d.has_stash,
                    "remote_head_missing": d.remote_head_missing,
                    "reason": d.reason,
                }));
            }
        }
    }

    ok_json(out)
}

async fn api_list_vault_mounts(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let provider_opt = mgr.remote_provider();
    let mut mounts_by_view = serde_json::Map::new();

    if let Some(provider) = provider_opt {
        if let Ok(views) = mgr.list_views() {
            for v in views {
                if let Ok(records) = provider.list_mounts(&v.view_name, true) {
                    mounts_by_view.insert(
                        v.view_name,
                        serde_json::to_value(records).unwrap_or(serde_json::Value::Null),
                    );
                }
            }
        }
    }

    ok_json(serde_json::json!({
        "vault_id": mgr.header.vault_id,
        "remote_mounts": mounts_by_view,
    }))
}

async fn api_prune_vault_mounts(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<PruneMountsRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let Some(provider) = mgr.remote_provider() else {
        return err_json("No remote provider configured for this vault");
    };

    let mut pruned_count = 0;
    let target_views: Vec<String> = if let Some(v) = req.view {
        vec![v]
    } else {
        mgr.list_views()
            .unwrap_or_default()
            .into_iter()
            .map(|vh| vh.view_name)
            .collect()
    };

    for view_name in target_views {
        if let Some(ref mid) = req.mount_id {
            if let Ok(true) = provider.remove_mount(&view_name, mid) {
                pruned_count += 1;
            }
        } else if let Ok(records) = provider.list_mounts(&view_name, true) {
            let active_records = provider.list_mounts(&view_name, false).unwrap_or_default();
            let active_ids: std::collections::HashSet<String> =
                active_records.into_iter().map(|r| r.mount_id).collect();
            for rec in records {
                if !active_ids.contains(&rec.mount_id) {
                    if let Ok(true) = provider.remove_mount(&view_name, &rec.mount_id) {
                        pruned_count += 1;
                    }
                }
            }
        }
    }

    ok_json(serde_json::json!({
        "pruned": pruned_count,
    }))
}

async fn api_cache_clean(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let vault_id = mgr.header.vault_id.clone();
    let gate_key = (vault_id.clone(), "__vault__".to_string());

    run_gated_task(
        state,
        TaskKind::CacheClean,
        Some(vault_id),
        None,
        Some(gate_key),
        "Cleaning stale cache layers…",
        q.is_async,
        move |_task, progress| {
            progress.check_cancelled("Cache clean")?;
            let cleaned = mgr.cleanup_stale_cache_with_progress(true, Some(progress))?;
            Ok(serde_json::json!({
                "cleaned_layers": cleaned,
            }))
        },
    )
    .await
}

async fn api_extension_action(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<ExtensionActionRequest>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(None) {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(tarfs_mount::ExtensionActionResponse {
                    ok: false,
                    message: "No vault unlocked in tarfsd".to_string(),
                    badge_status: None,
                    payload: serde_json::Value::Null,
                }),
            );
        }
    };
    let bridge = MacOsExtensionBridge::new(mgr);
    match bridge.handle_action(req) {
        Ok(resp) => (StatusCode::OK, Json(resp)),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(tarfs_mount::ExtensionActionResponse {
                ok: false,
                message: e.to_string(),
                badge_status: None,
                payload: serde_json::Value::Null,
            }),
        ),
    }
}

async fn api_get_cloud_config(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    let cfg = state.cloud_config.lock().unwrap().clone();
    ok_json(cfg)
}

fn is_same_cloud_destination(
    prev: &tarfs_cloud::CloudProviderConfig,
    next: &tarfs_cloud::CloudProviderConfig,
) -> bool {
    let norm_opt = |s: &Option<String>| {
        s.as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let prev_ns = norm_opt(&prev.namespace)
        .unwrap_or_else(|| tarfs_cloud::DEFAULT_GDRIVE_NAMESPACE.to_string());
    let next_ns = norm_opt(&next.namespace)
        .unwrap_or_else(|| tarfs_cloud::DEFAULT_GDRIVE_NAMESPACE.to_string());

    prev.provider == next.provider
        && prev_ns == next_ns
        && norm_opt(&prev.local_sync_folder) == norm_opt(&next.local_sync_folder)
        && norm_opt(&prev.s3_bucket) == norm_opt(&next.s3_bucket)
        && norm_opt(&prev.s3_region) == norm_opt(&next.s3_region)
        && norm_opt(&prev.s3_endpoint) == norm_opt(&next.s3_endpoint)
}

async fn api_cloud_config(
    State(state): State<Arc<DaemonState>>,
    transport: Option<Extension<crate::unix_socket::TransportKind>>,
    headers: HeaderMap,
    Json(req): Json<CloudConfigRequest>,
) -> impl IntoResponse {
    if (req.secret.is_some() || req.oauth_client_secret.is_some())
        && !check_secure_transport(
            transport,
            &headers,
            state.allow_insecure_http,
            state.trust_forwarded_headers,
        )
    {
        return forbidden_json(
            "Insecure HTTP rejected: cloud credentials must be submitted over HTTPS or Unix socket",
        );
    }

    let has_sync_folder = req
        .config
        .local_sync_folder
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let is_mode_b_provider = matches!(
        req.config.provider,
        Some(
            tarfs_cloud::CloudProviderKind::Gdrive
                | tarfs_cloud::CloudProviderKind::Onedrive
                | tarfs_cloud::CloudProviderKind::S3
        )
    );
    if has_sync_folder && is_mode_b_provider {
        return err_json(
            "Mode A (local_sync_folder) and Mode B (cloud provider) are mutually exclusive",
        );
    }

    // Serialize *all* config writes. With the write lock held, the same-destination
    // comparison below reflects the latest published config and cannot go stale before publish.
    // Same-destination credential refreshes remain allowed while mounted; destination changes
    // additionally take the lifecycle gate that excludes active/reserved/in-flight mounts.
    let _config_write = state.cloud_config_write.lock().await;

    let same_dest = {
        let prev_cfg = state.cloud_config.lock().unwrap();
        prev_cfg
            .as_ref()
            .is_some_and(|prev| is_same_cloud_destination(prev, &req.config))
    };
    let _reconfig_guard = if same_dest {
        None
    } else {
        match state.begin_cloud_reconfig() {
            Ok(g) => Some(g),
            Err(e) => return conflict_json(format!("{e:#}"), None),
        }
    };

    if let Some(ref sec) = req.secret {
        if req.save_to_keychain.unwrap_or(false) {
            if let Some(ref acct) = req.config.keychain_account {
                let kc = SystemKeychain::platform_default();
                if let Err(e) = kc.store_secret("com.tarfs.cloud", acct, sec.as_bytes()) {
                    return err_json(format!("Failed to persist cloud secret to keychain: {e}"));
                }
            }
        }
        *state.cloud_secret.lock().unwrap() = Some(zeroize::Zeroizing::new(sec.clone()));
    }
    if let Some(ref csec) = req.oauth_client_secret {
        *state.cloud_client_secret.lock().unwrap() = Some(zeroize::Zeroizing::new(csec.clone()));
    }

    {
        let mut oauth_slot = state.oauth_manager.lock().unwrap();
        *state.cloud_config.lock().unwrap() = Some(req.config.clone());
        state
            .cloud_config_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *oauth_slot = None;
    }
    if matches!(
        req.config.provider,
        Some(tarfs_cloud::CloudProviderKind::Gdrive | tarfs_cloud::CloudProviderKind::Onedrive)
    ) {
        let state_sec = state
            .cloud_secret
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| z.as_str().to_string());
        let state_client_sec = state
            .cloud_client_secret
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| z.as_str().to_string());
        if let Ok(mgr) = tarfs_cloud::resolve_oauth_manager_for_config(
            &req.config,
            state_sec.as_deref(),
            state_client_sec.as_deref(),
        ) {
            *state.oauth_manager.lock().unwrap() = Some(mgr);
        }
    }

    let unlocked_vaults: Vec<Arc<tarfs_vfs::VaultManager>> = {
        let vaults = state.vaults.lock().unwrap();
        vaults.values().cloned().collect()
    };
    for mgr in unlocked_vaults {
        match resolve_remote_provider(&state, &mgr.vault_dir, None, None, None, None, None) {
            Ok(Some(provider)) => {
                mgr.set_remote_provider_deferred_cleanup(provider.clone());
                let mgr_bg = mgr.clone();
                tokio::task::spawn_blocking(move || {
                    let _ = mgr_bg.cleanup_stale_mounts(provider.as_ref());
                });
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    "Failed to refresh remote provider for unlocked vault '{}': {e:#}",
                    mgr.header.vault_id
                );
            }
        }
    }

    ok_json(serde_json::json!({
        "configured": true,
        "provider": req.config.provider.map(|p| p.as_str()),
        "namespace": req.config.namespace.unwrap_or_else(|| tarfs_cloud::DEFAULT_GDRIVE_NAMESPACE.to_string()),
    }))
}

async fn api_cloud_test(
    State(state): State<Arc<DaemonState>>,
    transport: Option<Extension<crate::unix_socket::TransportKind>>,
    headers: HeaderMap,
    body: Option<Json<CloudTestRequest>>,
) -> impl IntoResponse {
    let req = body.map(|b| b.0);
    let has_secret = req
        .as_ref()
        .is_some_and(|r| r.secret.is_some() || r.oauth_client_secret.is_some());
    if has_secret
        && !check_secure_transport(
            transport,
            &headers,
            state.allow_insecure_http,
            state.trust_forwarded_headers,
        )
    {
        return forbidden_json(
            "Insecure HTTP rejected: cloud credentials must be submitted over HTTPS or Unix socket",
        );
    }

    let state_cfg = state.cloud_config.lock().unwrap().clone();
    let req_cfg = req
        .as_ref()
        .and_then(|r| r.config.clone())
        .filter(|c| c.provider.is_some());
    let cfg = match req_cfg.or(state_cfg) {
        Some(c) => c,
        None => return err_json("No cloud provider configured; call POST /api/v1/cloud/config first"),
    };
    let state_sec = state
        .cloud_secret
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let sec = req
        .as_ref()
        .and_then(|r| r.secret.as_deref())
        .or(state_sec.as_deref());
    let state_client_sec = state
        .cloud_client_secret
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let client_sec = req
        .as_ref()
        .and_then(|r| r.oauth_client_secret.as_deref())
        .or(state_client_sec.as_deref());
    let cloud_transport = state.cloud_transport.lock().unwrap().clone();

    match tarfs_cloud::test_cloud_connection_with_client_secret(
        &cfg,
        sec,
        client_sec,
        cloud_transport,
    ) {
        Ok(status) => ok_json(status),
        Err(e) => err_json(e),
    }
}

async fn api_cloud_vaults(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<CloudVaultsQuery>,
) -> impl IntoResponse {
    let mut cfg = match state.cloud_config.lock().unwrap().clone() {
        Some(c) => c,
        None => return err_json("No cloud provider configured; call POST /api/v1/cloud/config first"),
    };
    if let Some(ns) = q.namespace {
        cfg.namespace = Some(ns);
    }
    let state_sec = state
        .cloud_secret
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let state_client_sec = state
        .cloud_client_secret
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let cloud_transport = state.cloud_transport.lock().unwrap().clone();
    match tarfs_cloud::discover_cloud_vaults_with_client_secret(
        &cfg,
        state_sec.as_deref(),
        state_client_sec.as_deref(),
        cloud_transport,
    ) {
        Ok(vaults) => ok_json(serde_json::json!({ "vaults": vaults })),
        Err(e) => err_json(e),
    }
}

async fn api_cloud_vaults_post(
    State(state): State<Arc<DaemonState>>,
    transport: Option<Extension<crate::unix_socket::TransportKind>>,
    headers: HeaderMap,
    body: Option<Json<CloudTestRequest>>,
) -> impl IntoResponse {
    let req = body.map(|b| b.0);
    let has_secret = req
        .as_ref()
        .is_some_and(|r| r.secret.is_some() || r.oauth_client_secret.is_some());
    if has_secret
        && !check_secure_transport(
            transport,
            &headers,
            state.allow_insecure_http,
            state.trust_forwarded_headers,
        )
    {
        return forbidden_json(
            "Insecure HTTP rejected: cloud credentials must be submitted over HTTPS or Unix socket",
        );
    }

    let state_cfg = state.cloud_config.lock().unwrap().clone();
    let req_cfg = req
        .as_ref()
        .and_then(|r| r.config.clone())
        .filter(|c| c.provider.is_some());
    let cfg = match req_cfg.or(state_cfg) {
        Some(c) => c,
        None => return err_json("No cloud provider configured; call POST /api/v1/cloud/config first"),
    };
    let state_sec = state
        .cloud_secret
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let sec = req
        .as_ref()
        .and_then(|r| r.secret.as_deref())
        .or(state_sec.as_deref());
    let cloud_transport = state.cloud_transport.lock().unwrap().clone();
    match tarfs_cloud::discover_cloud_vaults(&cfg, sec, cloud_transport) {
        Ok(vaults) => ok_json(serde_json::json!({ "vaults": vaults })),
        Err(e) => err_json(e),
    }
}

async fn api_verify_durability(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    body: Option<Json<VerifyDurabilityRequest>>,
) -> impl IntoResponse {
    let req = body.map(|b| b.0).unwrap_or(VerifyDurabilityRequest {
        vault_id: None,
        layer_ids: None,
        local_sync_folder: None,
    });
    let mgr = match state.get_vault(req.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let Some(provider) = mgr.remote_provider() else {
        return err_json("No remote provider configured on this vault");
    };
    let Some(cache) = mgr.tar_reader().layer_cache() else {
        return err_json("No layer cache available on this vault");
    };

    let layer_ids = match req.layer_ids {
        Some(ids) => ids,
        None => match mgr.list_layers_for_view_local(&view_name) {
            Ok(layers) => layers.into_iter().map(|l| l.layer_id).collect(),
            Err(e) => return err_json(e),
        },
    };

    let mut verifier = tarfs_cloud::DesktopSyncVerifier::new(provider);
    let sync_folder = req.local_sync_folder.or_else(|| {
        state
            .cloud_config
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|c| c.local_sync_folder.clone())
    });
    if let Some(folder) = sync_folder {
        verifier = verifier.with_local_sync_folder(PathBuf::from(folder));
    }

    match verifier.reconcile_pending_layers(cache, &layer_ids) {
        Ok(confirmed) => ok_json(serde_json::json!({
            "checked": layer_ids.len(),
            "confirmed_layers": confirmed,
        })),
        Err(e) => err_json(e),
    }
}
