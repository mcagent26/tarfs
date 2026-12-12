//! Daemon status route.

use tarfs_crypto::sync::MutexExt;
use super::*;

pub(super) async fn api_status(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr_res = state.get_vault(q.vault_id.as_deref());
    let mount_snapshot: std::collections::HashMap<String, Arc<std::sync::Mutex<LocalMountHandle>>> = {
        state.mounts.lock_or_recover().clone()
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
                let vaults = state.vaults.lock_or_recover();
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
