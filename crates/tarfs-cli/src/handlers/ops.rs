//! Snapshot, backup, merge, conflict resolution, compaction, and cache cleaning handlers.

use anyhow::{anyhow, Result};
use std::path::PathBuf;
use tarfs_vfs::ConflictResolution;

use crate::handlers::vault::{open_vault_with_remote, resolve_remote_provider, CliRemoteOptions};
use crate::prompt::prompt_passphrase;

pub fn handle_snapshot(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    message: String,
    force: bool,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let v = mgr.open_view(&view)?;
    let report = v.snapshot(&message, force)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn handle_backup(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    dest: Option<PathBuf>,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let v = mgr.open_view(&view)?;
    let report = v.backup(dest.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn handle_restore(
    backup_dir: PathBuf,
    target_vault_dir: PathBuf,
    passphrase: Option<String>,
    use_keychain: bool,
    overwrite: bool,
    publish_to_remote: bool,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let header = tarfs_crypto::VaultHeader::load_from_file(&backup_dir.join("tarfs.vault"))?;
    let master_key = if use_keychain {
        let kc = tarfs_crypto::keychain::SystemKeychain::platform_default();
        header.unlock_with_keychain(None, &kc)?
    } else {
        let pass = match passphrase {
            Some(p) => zeroize::Zeroizing::new(p),
            None => {
                if let Ok(env_p) = std::env::var("TARFS_PASSPHRASE") {
                    zeroize::Zeroizing::new(env_p)
                } else {
                    prompt_passphrase("Enter vault passphrase to restore backup: ")?
                }
            }
        };
        header.unlock_with_passphrase(&pass)?
    };
    let provider_opt = if publish_to_remote {
        resolve_remote_provider(remote)?
    } else {
        None
    };
    let report = tarfs_vfs::VaultManager::restore_backup_to_target(
        &backup_dir,
        &target_vault_dir,
        &master_key,
        provider_opt.as_deref(),
        overwrite,
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn handle_merge(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    target_view: String,
    source_view: Option<String>,
    head: Option<String>,
    all_siblings: bool,
    conflict_strategy: String,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let v = mgr.open_view(&target_view)?;
    let report = if all_siblings {
        let reports = v.merge_sibling_tips()?;
        reports.last().cloned().ok_or_else(|| anyhow!("No sibling tips to merge"))?
    } else if let Some(ref h) = head {
        v.merge_from_head(h, source_view.as_deref())?
    } else if let Some(ref src) = source_view {
        v.merge_from(src)?
    } else {
        let siblings = v.sibling_tips();
        if !siblings.is_empty() {
            let reports = v.merge_sibling_tips()?;
            reports.last().cloned().ok_or_else(|| anyhow!("No sibling tips to merge"))?
        } else {
            anyhow::bail!(
                "Must specify --source-view, --head, or --all-siblings to perform a merge"
            );
        }
    };

    // Apply conflict strategy if specified
    if conflict_strategy != "manual" {
        match conflict_strategy.to_lowercase().as_str() {
            "local" => {
                for path in &report.conflict_paths {
                    v.resolve_conflict(path, ConflictResolution::Local)?;
                }
            }
            "cloud" | "incoming" => {
                for path in &report.conflict_paths {
                    v.resolve_conflict(path, ConflictResolution::Incoming)?;
                }
            }
            "both" => {
                for path in &report.conflict_paths {
                    v.resolve_conflict(path, ConflictResolution::Both)?;
                }
            }
            "newer" => {
                for c in v.conflicts() {
                    let local_mtime = c.local_entry.as_ref().map(|e| e.mtime_sec).unwrap_or(0);
                    let inc_mtime = c.incoming_entry.as_ref().map(|e| e.mtime_sec).unwrap_or(0);
                    let choice = if inc_mtime >= local_mtime {
                        ConflictResolution::Incoming
                    } else {
                        ConflictResolution::Local
                    };
                    v.resolve_conflict(&c.path, choice)?;
                }
            }
            other => anyhow::bail!("Invalid --conflict-strategy: '{other}'"),
        }
    }

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub fn handle_conflicts(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let v = mgr.open_view(&view)?;
    let conflicts = v.conflicts();
    println!("{}", serde_json::to_string_pretty(&conflicts)?);
    Ok(())
}

pub fn handle_resolve(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    path: String,
    keep: String,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let v = mgr.open_view(&view)?;
    let strategy = match keep.as_str() {
        "local" => ConflictResolution::Local,
        "incoming" => ConflictResolution::Incoming,
        "both" => ConflictResolution::Both,
        other => anyhow::bail!("Invalid --keep strategy: {other}"),
    };
    v.resolve_conflict(&path, strategy)?;
    println!("Resolved conflict on '{path}' with strategy {:?}", strategy);
    Ok(())
}

pub fn handle_compact(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    view: String,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let compacted_id = mgr.compact_view(&view)?;
    println!("Compacted view '{view}' into base layer '{compacted_id}'");
    Ok(())
}

pub fn handle_cache_clean(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
    let cleaned = mgr.cleanup_stale_cache(true)?;
    println!("Cleaned {cleaned} unreferenced cached layer(s).");
    Ok(())
}
