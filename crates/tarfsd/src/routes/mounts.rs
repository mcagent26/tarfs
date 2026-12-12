//! Mount, unmount, sync, mount pruning, cache cleanup and macOS extension routes.

use tarfs_crypto::sync::MutexExt;
use super::*;

pub(super) async fn api_mount_view(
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
        let mounts = state.mounts.lock_or_recover();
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
        let h = m.lock_or_recover();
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
                let mut mounts = state_clone.mounts.lock_or_recover();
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
                let removed = state_clone.mounts.lock_or_recover().remove(&mount_key);
                if let Some(m) = removed {
                    let _ = m.lock_or_recover().release_mount();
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
pub(super) struct UnmountQuery {
    vault_id: Option<String>,
    stash_if_dirty: Option<bool>,
    #[serde(rename = "async", default)]
    is_async: bool,
}

pub(super) async fn api_unmount_view(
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
            let mut handle = mount_arc.lock_or_recover();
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
                let mut mounts = state_clone.mounts.lock_or_recover();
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

pub(super) async fn api_sync_mount(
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
            let handle = handle_arc.lock_or_recover();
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

pub(super) async fn api_list_vault_mounts(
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

pub(super) async fn api_prune_vault_mounts(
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

pub(super) async fn api_cache_clean(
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

pub(super) async fn api_extension_action(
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
