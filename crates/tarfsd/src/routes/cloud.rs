//! Cloud provider configuration, connectivity test and remote vault listing routes.

use tarfs_crypto::sync::MutexExt;
use super::*;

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
    let state_cfg = state.cloud_config.lock_or_recover().clone();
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
            .lock_or_recover()
            .as_ref()
            .map(|z| z.as_str().to_string());
        let secret_ref = cloud_secret.or(state_sec.as_deref());
        let state_client_sec = state
            .cloud_client_secret
            .lock_or_recover()
            .as_ref()
            .map(|z| z.as_str().to_string());
        let client_sec_ref = oauth_client_secret.or(state_client_sec.as_deref());
        let transport = state.cloud_transport.lock_or_recover().clone();
        let use_shared_auth = cloud_opt.is_none()
            && cloud_secret.is_none()
            && oauth_client_secret.is_none()
            && matches!(
                cfg.provider,
                Some(tarfs_cloud::CloudProviderKind::Gdrive | tarfs_cloud::CloudProviderKind::Onedrive)
            );
        let shared_auth = if use_shared_auth {
            let existing = state.oauth_manager.lock_or_recover().clone();
            if existing.is_some() {
                existing
            } else if let Ok(mgr) =
                tarfs_cloud::resolve_oauth_manager_for_config(&cfg, secret_ref, client_sec_ref)
            {
            {
                // Check-and-install under the `oauth_manager` lock; config writers bump
                // `cloud_config_gen` while holding the same lock, so a manager derived from a
                // superseded config can never overwrite the published one.
                let mut slot = state.oauth_manager.lock_or_recover();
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

pub(super) async fn api_get_cloud_config(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    let cfg = state.cloud_config.lock_or_recover().clone();
    ok_json(cfg)
}

pub(super) fn is_same_cloud_destination(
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

pub(super) async fn api_cloud_config(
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
        let prev_cfg = state.cloud_config.lock_or_recover();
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
        *state.cloud_secret.lock_or_recover() = Some(zeroize::Zeroizing::new(sec.clone()));
    }
    if let Some(ref csec) = req.oauth_client_secret {
        *state.cloud_client_secret.lock_or_recover() = Some(zeroize::Zeroizing::new(csec.clone()));
    }

    {
        let mut oauth_slot = state.oauth_manager.lock_or_recover();
        *state.cloud_config.lock_or_recover() = Some(req.config.clone());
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
            .lock_or_recover()
            .as_ref()
            .map(|z| z.as_str().to_string());
        let state_client_sec = state
            .cloud_client_secret
            .lock_or_recover()
            .as_ref()
            .map(|z| z.as_str().to_string());
        if let Ok(mgr) = tarfs_cloud::resolve_oauth_manager_for_config(
            &req.config,
            state_sec.as_deref(),
            state_client_sec.as_deref(),
        ) {
            *state.oauth_manager.lock_or_recover() = Some(mgr);
        }
    }

    let unlocked_vaults: Vec<Arc<tarfs_vfs::VaultManager>> = {
        let vaults = state.vaults.lock_or_recover();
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

pub(super) async fn api_cloud_test(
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

    let state_cfg = state.cloud_config.lock_or_recover().clone();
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
        .lock_or_recover()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let sec = req
        .as_ref()
        .and_then(|r| r.secret.as_deref())
        .or(state_sec.as_deref());
    let state_client_sec = state
        .cloud_client_secret
        .lock_or_recover()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let client_sec = req
        .as_ref()
        .and_then(|r| r.oauth_client_secret.as_deref())
        .or(state_client_sec.as_deref());
    let cloud_transport = state.cloud_transport.lock_or_recover().clone();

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

pub(super) async fn api_cloud_vaults(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<CloudVaultsQuery>,
) -> impl IntoResponse {
    let mut cfg = match state.cloud_config.lock_or_recover().clone() {
        Some(c) => c,
        None => return err_json("No cloud provider configured; call POST /api/v1/cloud/config first"),
    };
    if let Some(ns) = q.namespace {
        cfg.namespace = Some(ns);
    }
    let state_sec = state
        .cloud_secret
        .lock_or_recover()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let state_client_sec = state
        .cloud_client_secret
        .lock_or_recover()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let cloud_transport = state.cloud_transport.lock_or_recover().clone();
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

pub(super) async fn api_cloud_vaults_post(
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

    let state_cfg = state.cloud_config.lock_or_recover().clone();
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
        .lock_or_recover()
        .as_ref()
        .map(|z| z.as_str().to_string());
    let sec = req
        .as_ref()
        .and_then(|r| r.secret.as_deref())
        .or(state_sec.as_deref());
    let cloud_transport = state.cloud_transport.lock_or_recover().clone();
    match tarfs_cloud::discover_cloud_vaults(&cfg, sec, cloud_transport) {
        Ok(vaults) => ok_json(serde_json::json!({ "vaults": vaults })),
        Err(e) => err_json(e),
    }
}
