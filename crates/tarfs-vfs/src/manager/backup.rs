//! Backup inspection and restore.

use super::*;

impl VaultManager {
    /// Inspect a TarFS backup directory (`tarfs.vault`, `heads/*`, `layers/*`, and
    /// `backups/backup_*.json`) without requiring decryption keys.
    ///
    /// Note: Unkeyed inspection validates `tarfs.vault` header structure and enumerates on-disk
    /// files, but cannot cryptographically authenticate encrypted heads/layers or unsigned
    /// `backup_*.json` manifest claims (`manifest_authenticated = false`).
    pub fn inspect_backup(backup_dir: &Path) -> Result<crate::types::BackupInspectionReport> {
        let vault_path = backup_dir.join("tarfs.vault");
        let header = tarfs_crypto::VaultHeader::load_from_file(&vault_path)
            .with_context(|| format!("Failed to load or validate backup vault header {:?}", vault_path))?;

        let mut views = Vec::new();
        let heads_dir = backup_dir.join("heads");
        if heads_dir.is_dir() {
            for entry in std::fs::read_dir(&heads_dir)
                .with_context(|| format!("Failed to read backup heads directory {:?}", heads_dir))?
            {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if let Some(view_name) = fname.strip_suffix(".head.enc") {
                    validate_id("view name", view_name)?;
                    views.push(view_name.to_string());
                }
            }
        }
        views.sort();

        let mut tar_ids = HashSet::new();
        let mut idx_ids = HashSet::new();
        let layers_dir = backup_dir.join("layers");
        if layers_dir.is_dir() {
            for entry in std::fs::read_dir(&layers_dir)
                .with_context(|| format!("Failed to read backup layers directory {:?}", layers_dir))?
            {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if let Some(lid) = fname.strip_suffix(".tar") {
                    validate_id("layer id", lid)?;
                    tar_ids.insert(lid.to_string());
                } else if let Some(lid) = fname.strip_suffix(".idx.enc") {
                    validate_id("layer id", lid)?;
                    idx_ids.insert(lid.to_string());
                }
            }
        }
        let layer_count = tar_ids.len();
        let has_complete_layer_pairs = tar_ids == idx_ids;

        let mut untrusted_manifest_timestamp: Option<String> = None;
        let mut untrusted_manifest_layer_count: Option<usize> = None;
        let backups_dir = backup_dir.join("backups");
        if backups_dir.is_dir() {
            for entry in std::fs::read_dir(&backups_dir)
                .with_context(|| format!("Failed to read backup manifests directory {:?}", backups_dir))?
            {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.starts_with("backup_") && fname.ends_with(".json") {
                    let data = std::fs::read(entry.path())?;
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&data) {
                        let ts = val
                            .get("timestamp")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        let vl = val
                            .get("verified_layers")
                            .and_then(|v| v.as_u64())
                            .map(|n| n as usize);
                        let is_newer = match (&untrusted_manifest_timestamp, &ts) {
                            (None, Some(_)) => true,
                            (Some(prev), Some(curr)) => curr > prev,
                            _ => false,
                        };
                        if is_newer {
                            untrusted_manifest_timestamp = ts;
                            untrusted_manifest_layer_count = vl;
                        }
                    }
                }
            }
        }

        Ok(crate::types::BackupInspectionReport {
            backup_dir: backup_dir.to_path_buf(),
            vault_id: header.vault_id,
            views,
            layer_count,
            has_complete_layer_pairs,
            manifest_authenticated: false,
            untrusted_manifest_layer_count,
            untrusted_manifest_timestamp,
        })
    }

    /// Restore a verified TarFS backup directory into `target_vault_dir`, and optionally
    /// publish `tarfs.vault`, `layers/*`, and `heads/*` to `remote_provider` (Mode A or Mode B).
    pub fn restore_backup_to_target(
        backup_dir: &Path,
        target_vault_dir: &Path,
        master_key: &MasterKey,
        remote_provider: Option<&dyn crate::provider::RemoteStorageProvider>,
        overwrite_allow: bool,
    ) -> Result<crate::types::RestoreReport> {
        let src_vault = backup_dir.join("tarfs.vault");
        let header = tarfs_crypto::VaultHeader::load_from_file(&src_vault)
            .with_context(|| format!("Failed to load backup vault header {:?}", src_vault))?;
        let vault_bytes = std::fs::read(&src_vault)?;

        let dst_vault = target_vault_dir.join("tarfs.vault");
        if !overwrite_allow && dst_vault.exists() {
            return Err(anyhow!(
                "Target vault directory {:?} already contains tarfs.vault (pass overwrite_allow=true to overwrite)",
                target_vault_dir
            ));
        }

        // 1. Authenticate all backup heads, compute their full reachable DAG + cross-layer
        //    blob closure, and cryptographically verify every required layer BEFORE writing anything.
        let mut verified_heads: Vec<(String, ViewHead, Vec<u8>)> = Vec::new();
        let src_heads_dir = backup_dir.join("heads");
        if src_heads_dir.is_dir() {
            for entry in std::fs::read_dir(&src_heads_dir)? {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if let Some(view_name) = fname.strip_suffix(".head.enc") {
                    validate_id("view name", view_name)?;
                    let head = ViewHead::load(backup_dir, view_name, master_key)
                        .with_context(|| format!("Failed to authenticate backup head '{view_name}'"))?;
                    let bytes = std::fs::read(entry.path())?;
                    verified_heads.push((view_name.to_string(), head, bytes));
                }
            }
        }
        verified_heads.sort_by(|a, b| a.0.cmp(&b.0));

        let head_ids: Vec<String> = verified_heads
            .iter()
            .filter_map(|(_, h, _)| h.head_layer_id.clone())
            .collect();
        let mut required_layers = std::collections::BTreeSet::new();
        if !head_ids.is_empty() {
            let dag = LayerDag::load_reachable_with_cache(backup_dir, master_key, &head_ids, None)
                .with_context(|| "Backup restore failed verifying reachable layer DAG closure")?;
            for (lid, idx) in &dag.layers {
                required_layers.insert(lid.clone());
                for entry in &idx.entries {
                    if !entry.blob_layer_id.is_empty() {
                        required_layers.insert(entry.blob_layer_id.clone());
                    }
                }
            }
        }

        let src_layers_dir = backup_dir.join("layers");
        let layer_ids: Vec<String> = required_layers.into_iter().collect();
        for lid in &layer_ids {
            validate_id("layer id", lid)?;
            let tar_path = src_layers_dir.join(format!("{lid}.tar"));
            let idx_path = src_layers_dir.join(format!("{lid}.idx.enc"));
            if !tar_path.is_file() {
                return Err(anyhow!(
                    "Backup restore failed: missing required layer archive {:?}",
                    tar_path
                ));
            }
            if !idx_path.is_file() {
                return Err(anyhow!(
                    "Backup restore failed: missing required layer index {:?}",
                    idx_path
                ));
            }
            load_layer_index_with_recovery(backup_dir, master_key, lid)
                .with_context(|| format!("Backup restore failed verifying index for '{lid}'"))?;
            tarfs_tar::rebuild_index_from_tar(backup_dir, master_key, lid)
                .with_context(|| format!("Backup restore failed verifying tar for '{lid}'"))?;
        }

        // 2. Materialize verified backup into target_vault_dir atomically.
        create_dir_all_private(target_vault_dir)?;
        create_dir_all_private(&target_vault_dir.join("layers"))?;
        create_dir_all_private(&target_vault_dir.join("heads"))?;
        create_dir_all_private(&target_vault_dir.join("backups"))?;

        atomic_write(&dst_vault, &vault_bytes)?;

        for lid in &layer_ids {
            for ext in ["tar", "idx.enc"] {
                let src_file = src_layers_dir.join(format!("{lid}.{ext}"));
                if src_file.is_file() {
                    let dst_file = target_vault_dir.join("layers").join(format!("{lid}.{ext}"));
                    let tmp_dst = temp_sibling(&dst_file);
                    let res = (|| -> Result<()> {
                        std::fs::copy(&src_file, &tmp_dst)?;
                        commit_temp(&tmp_dst, &dst_file, true)?;
                        Ok(())
                    })();
                    cleanup_on_err(res, &[&tmp_dst])?;
                }
            }
        }

        let mut restored_views = Vec::new();
        for (view_name, _head, bytes) in &verified_heads {
            let dst_head = target_vault_dir.join("heads").join(format!("{view_name}.head.enc"));
            atomic_write(&dst_head, bytes)?;
            restored_views.push(view_name.clone());
        }

        let src_backups_dir = backup_dir.join("backups");
        if src_backups_dir.is_dir() {
            for entry in std::fs::read_dir(&src_backups_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let bytes = std::fs::read(entry.path())?;
                    atomic_write(&target_vault_dir.join("backups").join(entry.file_name()), &bytes)?;
                }
            }
        }

        if overwrite_allow {
            let keep_views: HashSet<&str> =
                restored_views.iter().map(|s| s.as_str()).collect();
            let dst_heads_dir = target_vault_dir.join("heads");
            if dst_heads_dir.is_dir() {
                for entry in std::fs::read_dir(&dst_heads_dir)? {
                    let entry = entry?;
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let keep = fname
                        .strip_suffix(".head.enc")
                        .is_some_and(|v| keep_views.contains(v));
                    if !keep && entry.file_type()?.is_file() {
                        std::fs::remove_file(entry.path())?;
                    }
                }
            }

            let keep_layers: HashSet<&str> = layer_ids.iter().map(|s| s.as_str()).collect();
            let dst_layers_dir = target_vault_dir.join("layers");
            if dst_layers_dir.is_dir() {
                for entry in std::fs::read_dir(&dst_layers_dir)? {
                    let entry = entry?;
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let lid_opt = fname
                        .strip_suffix(".tar")
                        .or_else(|| fname.strip_suffix(".idx.enc"));
                    let keep = lid_opt.is_some_and(|l| keep_layers.contains(l));
                    if !keep && entry.file_type()?.is_file() {
                        std::fs::remove_file(entry.path())?;
                    }
                }
            }

            let dst_stash_dir = target_vault_dir.join("stash");
            if dst_stash_dir.exists() {
                std::fs::remove_dir_all(&dst_stash_dir)?;
            }
        }

        // 3. Optionally publish to active Mode A or Mode B remote provider.
        let mut published_to_remote = false;
        if let Some(provider) = remote_provider {
            provider.upload_vault_header(&vault_bytes)?;
            for lid in &layer_ids {
                let tar_path = src_layers_dir.join(format!("{lid}.tar"));
                let idx_path = src_layers_dir.join(format!("{lid}.idx.enc"));
                provider.upload_layer_file(lid, &tar_path, &idx_path)?;
                if !provider.verify_remote_durability(lid)? {
                    return Err(anyhow!(
                        "Remote provider '{}' failed to confirm durability for restored layer '{}'",
                        provider.provider_name(),
                        lid
                    ));
                }
            }
            for (view_name, head, _bytes) in &verified_heads {
                let head_id = head.head_layer_id.as_deref().unwrap_or(view_name.as_str());
                let head_bytes = head.encrypt_to_bytes(master_key)?;
                provider.publish_view_head(view_name, head_id, &head_bytes)?;
            }
            published_to_remote = true;
        }

        Ok(crate::types::RestoreReport {
            vault_id: header.vault_id,
            target_vault_dir: target_vault_dir.to_path_buf(),
            restored_views,
            restored_layers: layer_ids.len(),
            published_to_remote,
        })
    }
}
