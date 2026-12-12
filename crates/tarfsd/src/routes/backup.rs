//! Backup, backup inspection and restore routes.

use tarfs_crypto::sync::MutexExt;
use super::*;

pub(super) async fn api_backup(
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
            .lock_or_recover()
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
                let handle = m.lock_or_recover();
                handle
                    .sync_from_mount_dir()
                    .map_err(|e| anyhow::anyhow!("Reconciliation failed prior to backup: {e:#}"))?;
                handle.view.clone()
            } else {
                mgr.open_view(&view_name)?
            };

            for other_arc in &other_mounts {
                progress.check_cancelled("Backup")?;
                let mut other = other_arc.lock_or_recover();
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
                    let mut handle = m.lock_or_recover();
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

pub(super) async fn api_inspect_backup(
    Json(req): Json<InspectBackupRequest>,
) -> impl IntoResponse {
    let backup_dir = PathBuf::from(&req.backup_dir);
    match tokio::task::spawn_blocking(move || VaultManager::inspect_backup(&backup_dir)).await {
        Ok(Ok(report)) => ok_json(report),
        Ok(Err(e)) => err_json(e),
        Err(e) => err_json(format!("Backup inspection task panicked: {e}")),
    }
}

pub(super) async fn api_restore_backup(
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
            let vaults = st.vaults.lock_or_recover();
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
                .lock_or_recover()
                .iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect()
        };
        let vid_prefix = format!("{vid}:");
        for (k, m) in mount_snapshot {
            let dir_match = canonicalize_mount_point(&m.lock_or_recover().view.vault_dir) == target;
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
