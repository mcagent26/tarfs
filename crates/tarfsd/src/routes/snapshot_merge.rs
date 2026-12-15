//! Snapshot, merge and conflict-resolution routes.

use tarfs_crypto::sync::MutexExt;
use super::*;

pub(super) async fn api_snapshot(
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
                let handle = m.lock_or_recover();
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
                let mut handle = m.lock_or_recover();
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

pub(super) async fn api_merge(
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
                pick_up_remote_changes(&mgr, &view, &view_name, task)?;
                task.set_running(40, "Merging head…");
                view.merge_from_head(h, req.source_view.as_deref())?
            } else if let Some(ref src) = req.source_view {
                pick_up_remote_changes(&mgr, &view, &view_name, task)?;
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
                let handle = m.lock_or_recover();
                if let Err(e) = handle.project_vfs_to_mount_dir() {
                    tracing::warn!("Failed to project VFS to mount dir after resolve: {e:#}");
                }
            }

            Ok(serde_json::to_value(report)?)
        },
    )
    .await
}

pub(super) async fn api_conflicts(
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

pub(super) async fn api_resolve(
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
                let handle = m.lock_or_recover();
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

/// Before merging another view or head into `view`, fold in any newer snapshots published
/// to the remote provider (e.g. from another machine), so a merge never works on a stale head.
fn pick_up_remote_changes(
    mgr: &tarfs_vfs::manager::VaultManager,
    view: &Arc<tarfs_vfs::view::TarFsView>,
    view_name: &str,
    task: &TaskHandle,
) -> anyhow::Result<()> {
    let Some(provider) = mgr.remote_provider() else {
        return Ok(());
    };
    task.set_running(10, "Checking remote for newer snapshots…");
    let siblings = mgr
        .refresh_remote_tips_for_view(view, view_name, provider.as_ref())
        .map_err(|e| anyhow::anyhow!("Failed to refresh remote tips before merge: {e:#}"))?;
    if !siblings.is_empty() {
        task.set_running(25, "Merging newer remote snapshots…");
        view.merge_sibling_tips()?;
    }
    Ok(())
}
