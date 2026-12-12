//! Uploading layers and heads to the remote provider and recording their durability.

use super::*;

impl VaultManager {
    pub(super) fn is_layer_ancestor_via_provider(
        &self,
        candidate_ancestor: &str,
        descendant: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<bool> {
        let mut queue = vec![descendant.to_string()];
        let mut visited = HashSet::new();
        let layers_dir = self.vault_dir.join("layers");
        while let Some(curr) = queue.pop() {
            if curr == candidate_ancestor {
                return Ok(true);
            }
            if !visited.insert(curr.clone()) {
                continue;
            }
            let local_idx = layers_dir.join(format!("{curr}.idx.enc"));
            let idx = if local_idx.is_file() {
                tarfs_tar::load_layer_index(&self.vault_dir, &self.master_key, &curr)?
            } else if let Some(bytes) = provider.get_layer_idx(&curr)? {
                tarfs_tar::open_index(&self.master_key, &curr, &bytes)?
            } else {
                continue;
            };
            for p in idx.parents {
                if !visited.contains(&p) {
                    queue.push(p);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn sync_view_dag_layers_to_provider(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        self.sync_view_dag_layers_to_provider_with_progress(view_name, provider, None, 0, 100)
    }

    pub(super) fn sync_view_dag_layers_to_provider_with_progress(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::TaskProgress>,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<()> {
        validate_id("view name", view_name)?;
        let head = ViewHead::load(&self.vault_dir, view_name, &self.master_key)?;
        let Some(ref head_id) = head.head_layer_id else {
            return Ok(());
        };
        let cache_opt = self.layer_cache();
        upload_missing_local_dag_layers_with_progress(
            &self.vault_dir,
            &self.master_key,
            view_name,
            head_id,
            cache_opt.as_ref().map(|c| c.as_ref()),
            provider,
            progress,
            start_pct,
            end_pct,
        )
    }

    /// Synchronize an immutable layer to the configured remote provider and, upon confirmed
    /// durable upload acknowledgement, register its remote durability in the persistent cache.
    pub fn sync_layer_durability(&self, layer_id: &str) -> Result<()> {
        validate_id("layer id", layer_id)?;
        let provider = self
            .remote_provider()
            .ok_or_else(|| anyhow!("No remote storage provider configured"))?;
        self.sync_layer_to_provider(layer_id, provider.as_ref())
    }

    /// Upload and confirm durable persistence of a layer through a specific provider adapter.
    /// Only upon receiving positive durable acknowledgement from the provider is durability registered.
    /// Uses bounded streaming to avoid buffering whole archives in RAM.
    pub fn sync_layer_to_provider(
        &self,
        layer_id: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        self.sync_layer_to_provider_with_progress(layer_id, provider, None)
    }

    pub fn sync_layer_to_provider_with_progress(
        &self,
        layer_id: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::RemoteTransferProgress>,
    ) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let tar_path = self.vault_dir.join("layers").join(format!("{layer_id}.tar"));
        let idx_path = self.vault_dir.join("layers").join(format!("{layer_id}.idx.enc"));
        if !tar_path.exists() || !idx_path.exists() {
            return Err(anyhow!(
                "Cannot sync layer {layer_id}: layer files are missing from local vault directory"
            ));
        }

        // 1. Stream upload to provider without whole-file buffering
        provider.upload_layer_file_with_progress(layer_id, &tar_path, &idx_path, progress)?;

        if let Some(p) = progress {
            p.check_cancelled()?;
        }

        // 2. Query provider confirmation to establish verified remote durability
        if !provider.verify_remote_durability(layer_id)? {
            return Err(anyhow!(
                "Remote provider '{}' failed to confirm durable persistence of layer {}",
                provider.provider_name(),
                layer_id
            ));
        }

        // 3. Register durability in the local cache only for providers that confirm a
        // recoverable remote copy (not merely local persistence)
        if provider.confirms_cloud_durability() {
            if let Some(ref cache) = self.layer_cache() {
                cache.mark_remotely_durable(layer_id)?;
            }
        }
        Ok(())
    }

    /// Publish a view head to a remote provider adapter.
    pub fn sync_view_head_to_provider(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        validate_id("view name", view_name)?;
        let head = ViewHead::load(&self.vault_dir, view_name, &self.master_key)?;
        let head_bytes = head.encrypt_to_bytes(&self.master_key)?;
        let head_id = head.head_layer_id.as_deref().unwrap_or(view_name);
        provider.publish_view_head(view_name, head_id, &head_bytes)?;
        Ok(())
    }

    /// Register provider-confirmed remote durability for a layer after verifying with a provider.
    pub fn register_layer_remote_durability(
        &self,
        layer_id: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if !provider.verify_remote_durability(layer_id)? {
            return Err(anyhow!(
                "Cannot register remote durability for layer {layer_id}: provider '{}' did not confirm durability",
                provider.provider_name()
            ));
        }
        if !provider.confirms_cloud_durability() {
            return Err(anyhow!(
                "Cannot register remote durability for layer {layer_id}: provider '{}' only confirms local persistence",
                provider.provider_name()
            ));
        }
        if let Some(ref cache) = self.layer_cache() {
            cache.mark_remotely_durable(layer_id)?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn upload_missing_local_dag_layers_with_progress(
    vault_dir: &Path,
    master_key: &MasterKey,
    view_name: &str,
    head_id: &str,
    layer_cache: Option<&tarfs_tar::LayerCache>,
    provider: &dyn crate::provider::RemoteStorageProvider,
    progress: Option<&crate::provider::TaskProgress>,
    start_pct: u8,
    end_pct: u8,
) -> Result<()> {
    let dag = LayerDag::load_reachable_with_cache(vault_dir, master_key, &[head_id.to_string()], layer_cache)?;
    let layers_dir = vault_dir.join("layers");
    let order = dag.topological_order(head_id)?;
    let total = order.len().max(1);
    let span = end_pct.saturating_sub(start_pct) as usize;
    for (i, lid) in order.into_iter().enumerate() {
        if let Some(p) = progress {
            p.check_cancelled("Layer upload")?;
        }
        if provider.verify_remote_durability(&lid)? {
            continue;
        }
        let tar_path = layers_dir.join(format!("{lid}.tar"));
        let idx_path = layers_dir.join(format!("{lid}.idx.enc"));
        if tar_path.is_file() && idx_path.is_file() {
            let layer_start = start_pct.saturating_add(((i * span) / total) as u8);
            let layer_end = start_pct.saturating_add((((i + 1) * span) / total) as u8);
            let tp = progress.map(|p| p.transfer_progress(layer_start, layer_end, "Uploading layers"));
            provider.upload_layer_file_with_progress(&lid, &tar_path, &idx_path, tp.as_ref())?;
            if let Some(p) = progress {
                p.check_cancelled("Layer upload")?;
            }
            if !provider.verify_remote_durability(&lid)? {
                return Err(anyhow!(
                    "Remote provider '{}' failed to confirm durable persistence of layer {lid}",
                    provider.provider_name()
                ));
            }
            if provider.confirms_cloud_durability() {
                if let Some(cache) = layer_cache {
                    cache.mark_remotely_durable(&lid)?;
                }
            }
        } else {
            return Err(anyhow!(
                "Cannot sync local layer '{lid}' for view '{view_name}': local layer files are missing"
            ));
        }
    }
    Ok(())
}
