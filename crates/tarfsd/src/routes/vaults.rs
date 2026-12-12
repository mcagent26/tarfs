//! Vault init, unlock and lock routes.

use tarfs_crypto::sync::MutexExt;
use super::*;

pub(super) async fn api_list_vaults(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    let vaults = state.vaults.lock_or_recover();
    let def = state.default_vault.lock_or_recover();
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

pub(super) async fn api_init_vault(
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

pub(super) fn configure_vault_remote(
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

pub(super) async fn api_unlock_vault(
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

pub(super) async fn api_lock_vault(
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
        let mounts = state.mounts.lock_or_recover();
        mounts.values().cloned().collect()
    };
    for m in mount_snapshot {
        let h = m.lock_or_recover();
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
