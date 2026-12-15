//! View lifecycle routes: list, clone, compact, delete, resync and detached-view recovery.

use tarfs_crypto::sync::MutexExt;
use super::*;

pub(super) async fn api_list_views(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    if q.sync_remote && mgr.remote_provider().is_some() {
        let vault_id = mgr.header.vault_id.clone();
        if let Ok(views) = mgr.list_views() {
            for v in views {
                let mounted = matches!(
                    state.get_mount_for_vault(Some(&vault_id), &v.view_name),
                    Ok(Some(_))
                );
                mgr.sync_view_with_remote_best_effort(&v.view_name, mounted);
            }
        }
    }
    match mgr.list_views() {
        Ok(views) => ok_json(views),
        Err(e) => err_json(e),
    }
}

pub(super) async fn api_clone_view(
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

pub(super) async fn api_list_layers(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    // Refreshing the snapshot list also syncs with the remote so newer remote snapshots show up.
    if mgr.remote_provider().is_some() {
        let vault_id = mgr.header.vault_id.clone();
        let mounted = matches!(
            state.get_mount_for_vault(Some(&vault_id), &view_name),
            Ok(Some(_))
        );
        mgr.sync_view_with_remote_best_effort(&view_name, mounted);
    }
    match mgr.list_layers_for_view_summary(&view_name) {
        Ok(layers) => ok_json(layers),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Default, serde::Deserialize)]
pub(super) struct CompactRequest {
    #[serde(default)]
    layer_ids: Vec<String>,
    vault_id: Option<String>,
}

pub(super) async fn api_compact(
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
                let handle = m.lock_or_recover();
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
                    let mut handle = m.lock_or_recover();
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

pub(super) async fn api_delete_view(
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

pub(super) async fn api_resync_head(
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

pub(super) async fn api_list_detached(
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
    let mounts = state.mounts.lock_or_recover();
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
pub(super) struct RecoverAsRequest {
    new_view: String,
    mount_point: Option<String>,
    vault_id: Option<String>,
}

pub(super) async fn api_recover_as(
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
pub(super) struct DiscardDetachedRequest {
    mount_point: Option<String>,
    vault_id: Option<String>,
}

pub(super) async fn api_discard_detached(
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

pub(super) async fn api_list_all_detached(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    let tracked = match state.store.list_mounts() {
        Ok(list) => list,
        Err(e) => return err_json(e),
    };
    let mounts_guard = state.mounts.lock_or_recover();
    let vaults_guard = state.vaults.lock_or_recover();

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

pub(super) async fn api_verify_durability(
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
            .lock_or_recover()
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
