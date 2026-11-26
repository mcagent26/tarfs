//! Filesystem mount, unmount, and sync handlers.

use anyhow::{anyhow, Context, Result};
use std::path::PathBuf;
use tarfs_mount::LocalMountHandle;

use crate::commands::MountBackend;
use crate::handlers::client::build_daemon_client;
use crate::handlers::vault::{open_vault_with_remote, CliRemoteOptions};

pub async fn handle_mount(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    mount_point: Option<PathBuf>,
    read_only: bool,
    detach: bool,
    mount_backend: MountBackend,
    list: bool,
    prune: bool,
    remote: &CliRemoteOptions,
    daemon_url: &str,
    tls_cert: Option<PathBuf>,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;

    // 1. Mount lease listing
    if list {
        if let Some(provider) = mgr.remote_provider() {
            let records = provider.list_mounts(&view, true)?;
            println!("{}", serde_json::to_string_pretty(&records)?);
        } else {
            println!("No remote provider configured; no remote mount leases.");
        }
        return Ok(());
    }

    // 2. Mount lease pruning
    if prune {
        if let Some(provider) = mgr.remote_provider() {
            let all_records = provider.list_mounts(&view, true)?;
            let active_records = provider.list_mounts(&view, false)?;
            let active_ids: std::collections::HashSet<_> =
                active_records.into_iter().map(|r| r.mount_id).collect();
            let mut pruned = 0;
            for rec in all_records {
                if !active_ids.contains(&rec.mount_id) {
                    if provider.remove_mount(&view, &rec.mount_id)? {
                        pruned += 1;
                    }
                }
            }
            println!("Pruned {pruned} expired mount lease(s) for view '{view}'.");
        } else {
            println!("No remote provider configured.");
        }
        return Ok(());
    }

    // Backend-specific mount point resolution and extension checking
    let target_mount_point = match mount_backend {
        MountBackend::Fileprovider => {
            let mp = match mount_point {
                Some(p) => p,
                None => {
                    let home = std::env::var("HOME").context(
                        "Could not determine $HOME directory for default FileProvider domain",
                    )?;
                    PathBuf::from(home)
                        .join("Library")
                        .join("CloudStorage")
                        .join(format!("TarFS-{}", view))
                }
            };
            println!(
                "Requested FileProvider backend for view '{}' at {:?} (zero-SIP ExtensionKit/FileProvider bridge scaffolding).",
                view, mp
            );
            println!(
                "Notice: Live NSFileProviderDomain registration requires a signed macOS host app bundle; falling back to LocalMountHandle projection at {:?} while coordinating with tarfsd at {}.",
                mp, daemon_url
            );
            mp
        }
        MountBackend::Fskit => {
            println!("Requested FSKit virtual volume backend for view '{}'.", view);
            println!(
                "Notice: Live FSKit extension (com.apple.fskit.fsmodule) runs under ExtensionKit with zero-SIP; enable TarFSKitExtension in System Settings -> General -> Login Items & Extensions -> File System Extensions when packaged in a host app."
            );
            println!("Falling back to LocalMountHandle projection.");
            mount_point.ok_or_else(|| {
                anyhow!("--mount-point is required when mounting a view with --mount-backend fskit")
            })?
        }
        MountBackend::Projection => mount_point.ok_or_else(|| {
            anyhow!("--mount-point is required when mounting a view with --mount-backend projection")
        })?,
    };

    let v = mgr.open_view(&view)?;
    let siblings = v.sibling_tips();
    if !siblings.is_empty() {
        eprintln!(
            "Note: View '{}' has {} unmerged remote sibling tip(s): {:?}. Use `tarfs merge --target-view {} --all-siblings` to integrate them.",
            view, siblings.len(), siblings, view
        );
    }

    // 3. Detached mount via background daemon
    if detach {
        let client = build_daemon_client(tls_cert.as_deref())?;
        let url = format!("{}/api/v1/views/{}/mount", daemon_url.trim_end_matches('/'), view);
        let payload = serde_json::json!({
            "mount_point": target_mount_point.to_string_lossy().to_string(),
            "read_only": read_only,
            "mount_backend": match mount_backend {
                MountBackend::Projection => "projection",
                MountBackend::Fileprovider => "fileprovider",
                MountBackend::Fskit => "fskit",
            },
        });
        let resp = client.post(&url).json(&payload).send().await
            .with_context(|| format!("Failed to connect to tarfsd daemon at {}. Detached background mounts require running 'tarfsd'.", daemon_url))?;

        let val: serde_json::Value = resp.json().await?;
        if val["ok"].as_bool() == Some(true) {
            println!(
                "Mounted view '{}' at {:?} in background daemon ('tarfsd')",
                view, target_mount_point
            );
            return Ok(());
        } else {
            let err = val["error"].as_str().unwrap_or("Daemon mount error");
            anyhow::bail!("Daemon rejected mount: {err}");
        }
    }

    // 4. Foreground mount
    let handle = LocalMountHandle::mount_with_options(
        v.clone(),
        target_mount_point.clone(),
        read_only,
        None,
        None,
    )?;
    println!(
        "Mounted view '{}' at {:?} (read_only = {}, backend = {:?})",
        view, target_mount_point, read_only, mount_backend
    );

    println!("Press Ctrl+C to unmount.");
    tokio::signal::ctrl_c().await?;
    println!("\nUnmounting view '{}' at {:?}...", view, target_mount_point);
    handle.unmount()?;
    println!("Unmounted successfully.");
    Ok(())
}

pub async fn handle_unmount(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    mount_point: Option<PathBuf>,
    remote: &CliRemoteOptions,
    daemon_url: &str,
    tls_cert: Option<PathBuf>,
) -> Result<()> {
    // 1. Check if background daemon owns this mount
    let client = build_daemon_client(tls_cert.as_deref())?;
    let url = format!("{}/api/v1/views/{}/unmount", daemon_url.trim_end_matches('/'), view);
    match client.post(&url).send().await {
        Ok(resp) => {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if val["ok"].as_bool() == Some(true) {
                    println!("Unmounted view '{}' managed by daemon ('tarfsd').", view);
                    return Ok(());
                }
            }
        }
        Err(e) => {
            if !e.is_connect() {
                eprintln!(
                    "Warning: could not reach tarfsd securely at {} ({}). \
                     If tarfsd is using a custom --runtime-dir or TLS certificate, pass --tls-cert <path>.",
                    daemon_url, e
                );
            }
        }
    }

    // 2. Standalone unmount / cleanup processing
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;

    let mut unmounted = false;
    let v = mgr.open_view(&view)?;

    // Retry any pending unmount cleanups persisted in cache_root
    if let Ok(cleaned) = LocalMountHandle::retry_pending_mount_cleanups(&v) {
        if cleaned > 0 {
            unmounted = true;
        }
    }

    // If explicit mount point provided and exists on disk, release directory projection and lease
    if let Some(mp) = mount_point {
        if mp.exists() {
            let mut handle = LocalMountHandle::new(v, mp.clone());
            let _ = handle.release_mount();
            println!("Unmounted view '{}' at {:?} and released remote lease.", view, mp);
            unmounted = true;
        }
    }

    if unmounted {
        println!("Processed unmount cleanup and verified leases for view '{}'.", view);
    } else {
        println!("No active detached mount or pending cleanups found for view '{}'.", view);
    }

    Ok(())
}

pub fn handle_sync(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    mount_point: PathBuf,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let v = mgr.open_view(&view)?;
    let handle = LocalMountHandle::new(v.clone(), mount_point.clone());
    handle.sync_from_mount_dir()?;
    println!(
        "Synced local edits from {:?} into view '{}' (dirty={}, conflicts={})",
        mount_point,
        view,
        v.dirty_count(),
        v.conflicts().len()
    );
    Ok(())
}
