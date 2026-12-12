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

mod backup;
mod cloud;
mod files;
mod mounts;
mod snapshot_merge;
mod status;
mod tasks;
mod vaults;
mod views;

use self::backup::*;
use self::cloud::*;
use self::files::*;
use self::mounts::*;
use self::snapshot_merge::*;
use self::status::*;
use self::tasks::*;
use self::vaults::*;
use self::views::*;

pub(crate) use self::cloud::resolve_remote_provider;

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
        // No CORS layer: same-origin only. Auth/Host/Origin checks run before any handler.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::auth::api_auth_middleware,
        ))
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
