//! View browsing, cloning, status, and daemon inspection handlers.

use anyhow::Result;
use std::path::PathBuf;

use crate::handlers::vault::{open_vault_with_remote, CliRemoteOptions};

pub fn handle_views(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let views = mgr.list_views()?;
    #[derive(serde::Serialize)]
    struct ViewListing {
        head: tarfs_tar::ViewHead,
        sibling_tips: Vec<String>,
    }
    let mut list = Vec::new();
    for vhead in views {
        let v = mgr.open_view(&vhead.view_name)?;
        list.push(ViewListing {
            head: vhead,
            sibling_tips: v.sibling_tips(),
        });
    }
    println!("{}", serde_json::to_string_pretty(&list)?);
    Ok(())
}

pub fn handle_clone(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    source_view: String,
    new_view: String,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let cloned = mgr.clone_view(&source_view, &new_view)?;
    println!(
        "Cloned view '{}' -> '{}' (head: {:?})",
        source_view,
        new_view,
        cloned.head_layer_id()
    );
    Ok(())
}

pub fn handle_status(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let v = mgr.open_view(&view)?;
    let status = serde_json::json!({
        "view": view,
        "head_layer_id": v.head_layer_id(),
        "dirty_count": v.dirty_count(),
        "conflict_count": v.conflicts().len(),
        "sibling_tips": v.sibling_tips(),
        "dirty_files": v.dirty_entries(),
    });
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

pub async fn handle_daemon_status(
    daemon_url: &str,
    tls_cert: Option<PathBuf>,
) -> Result<()> {
    let client = crate::handlers::client::build_daemon_client(tls_cert.as_deref())?;
    let url = format!("{}/api/v1/status", daemon_url.trim_end_matches('/'));
    let resp: serde_json::Value = client.get(&url).send().await?.json().await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    Ok(())
}
