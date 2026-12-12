//! View deletion, detached-view recovery, and stale cache/mount cleanup.

use super::*;

impl VaultManager {
    /// Inspect local views for uncommitted WAL/stash state (100% local, zero remote calls).
    /// Remote sync/divergence is reconciled when the user mounts/reattaches the view.
    pub fn list_detached_views(&self) -> Result<Vec<DetachedViewState>> {
        let local_views = self.list_views_local()?;
        let mut out = Vec::new();
        for vh in local_views {
            let view_cache_dir = self.cache_root.join("views").join(&vh.view_name);
            let has_stash = view_cache_dir.join("stash.idx.enc").exists()
                && view_cache_dir.join("stash.tar").exists();
            let dirty_count = if let Some(v) = self.get_open_view(&vh.view_name) {
                v.dirty_count()
            } else {
                let wal_path = view_cache_dir.join("wal.log");
                if wal_path.exists() {
                    std::fs::read(&wal_path)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<crate::types::ViewWalState>(&b).ok())
                        .map(|w| w.dirty.len())
                        .unwrap_or(0)
                } else {
                    0
                }
            };
            if dirty_count > 0 || has_stash {
                let mut reasons = Vec::new();
                if has_stash {
                    reasons.push("encrypted stash".to_string());
                }
                if dirty_count > 0 {
                    reasons.push(format!("{dirty_count} dirty item(s)"));
                }
                out.push(DetachedViewState {
                    view_name: vh.view_name,
                    head_layer_id: vh.head_layer_id,
                    dirty_count,
                    has_stash,
                    remote_head_missing: false,
                    reason: reasons.join(", "),
                });
            }
        }
        Ok(out)
    }

    /// Delete an unmounted non-default view locally and remotely, then prune any
    /// unreferenced remote `.tar` layers that belonged exclusively to the deleted view.
    pub fn delete_view(&self, view_name: &str) -> Result<()> {
        self.delete_view_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `delete_view`.
    pub fn delete_view_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<()> {
        if let Some(p) = progress {
            p.check_cancelled("Delete view")?;
            p.report(10, "Validating view deletion");
        }
        validate_id("view name", view_name)?;
        if view_name == "main" {
            return Err(anyhow!("Cannot delete the primary 'main' view"));
        }
        let local_views = self.list_views_local()?;
        if local_views.len() <= 1 && local_views.iter().any(|v| v.view_name == view_name) {
            return Err(anyhow!("Cannot delete the last remaining view '{view_name}'"));
        }

        if let Some(provider) = self.remote_provider() {
            if let Some(p) = progress {
                p.check_cancelled("Delete view")?;
                p.report(30, "Checking active remote mounts");
            }
            let active_mounts = provider.list_mounts(view_name, false)?;
            if !active_mounts.is_empty() {
                return Err(anyhow!(
                    "Cannot delete view '{view_name}': {} active remote mount(s) still reference it",
                    active_mounts.len()
                ));
            }
            if let Some(p) = progress {
                p.check_cancelled("Delete view")?;
                p.report(50, "Deleting remote view metadata");
            }
            provider.delete_remote_view(view_name)?;
        }

        if let Some(p) = progress {
            p.report(75, "Removing local view state");
        }
        self.views.lock_or_recover().remove(view_name);
        let head_path = self.vault_dir.join("heads").join(format!("{view_name}.head.enc"));
        if head_path.exists() {
            std::fs::remove_file(&head_path)
                .with_context(|| format!("Failed to remove local view head {:?}", head_path))?;
        }
        let view_cache_dir = self.cache_root.join("views").join(view_name);
        if view_cache_dir.exists() {
            std::fs::remove_dir_all(&view_cache_dir)
                .with_context(|| format!("Failed to remove local view cache {:?}", view_cache_dir))?;
        }

        if let Some(p) = progress {
            p.report(90, "Pruning unreferenced remote layers");
        }
        if let Err(e) = self.prune_unreferenced_remote_layers(&[]) {
            eprintln!("tarfs-vfs: skipping unreferenced remote layer GC after delete_view: {e}");
        }
        if let Some(p) = progress {
            p.report(100, "View deleted");
        }
        Ok(())
    }

    /// Save a detached view's local state (base head + stash/dirty CoW) as a new view,
    /// optionally syncing leftover files from `mount_point`, and discard the old detached stash/dirty state.
    pub fn save_detached_as_new_view(
        &self,
        source_view: &str,
        new_view: &str,
    ) -> Result<String> {
        validate_id("source view", source_view)?;
        validate_id("new view", new_view)?;
        let src = self.open_view(source_view)?;
        let src_head = src.head_layer_id();

        let _cloned = self.clone_view_from(source_view, new_view, src_head.as_deref())?;
        if src.dirty_count() > 0 {
            let _ = src.seal_dirty_to_stash()?;
            let src_tar = src.stash_tar_path();
            let src_idx = src.stash_idx_path();
            let dst_cache = self.cache_root.join("views").join(new_view);
            create_dir_all_private(&dst_cache)?;
            if src_tar.exists() && src_idx.exists() {
                std::fs::rename(&src_tar, dst_cache.join("stash.tar"))?;
                std::fs::rename(&src_idx, dst_cache.join("stash.idx.enc"))?;
            }
        }
        self.views.lock_or_recover().remove(new_view);
        let new_v = self.open_view(new_view)?;
        if new_v.dirty_count() > 0 {
            let report = new_v.snapshot(&format!("Recovered from '{source_view}'"), false)?;
            return Ok(report.layer_id);
        }
        if let Some(provider) = self.remote_provider() {
            self.sync_view_dag_layers_to_provider(new_view, provider.as_ref())?;
            self.sync_view_head_to_provider(new_view, provider.as_ref())?;
        }
        Ok(new_v.head_layer_id().unwrap_or_default())
    }

    /// Discard local detached stash/dirty CoW state for `view_name` (and stale unpushed local head if any).
    pub fn discard_detached_view(&self, view_name: &str) -> Result<()> {
        validate_id("view name", view_name)?;
        self.views.lock_or_recover().remove(view_name);
        let view_cache_dir = self.cache_root.join("views").join(view_name);
        for fname in ["stash.tar", "stash.idx.enc", "wal.log", "pending_publication.json"] {
            let p = view_cache_dir.join(fname);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        let upper = view_cache_dir.join("upper");
        if upper.exists() {
            let _ = std::fs::remove_dir_all(&upper);
        }
        if let Some(provider) = self.remote_provider() {
            if let Ok(local_head) = ViewHead::load(&self.vault_dir, view_name, &self.master_key) {
                if let Some(ref hid) = local_head.head_layer_id {
                    if matches!(provider.get_view_head_by_id(view_name, hid), Ok(None)) {
                        let head_path = self.vault_dir.join("heads").join(format!("{view_name}.head.enc"));
                        let _ = std::fs::remove_file(&head_path);
                        let _ = self.pull_view_from_provider(view_name, provider.as_ref());
                    }
                }
            }
        }
        Ok(())
    }

    /// Scan all active view heads to establish complete live references (including both DAG layers
    /// and cross-layer `blob_layer_id`s), and evict eligible unreferenced cached layers.
    ///
    /// Fails closed if:
    /// - The vault is in offline mode or `vault_dir` is unreachable (cannot verify live references).
    /// - `heads/` directory is missing, empty, or cannot be read.
    /// - Any view head fails to load or authenticate.
    /// - Any reachable DAG layer or index fails to load.
    ///
    /// Per-layer remote durability is verified against the remote vault before eviction.
    pub fn cleanup_stale_cache(&self, remotely_durable: bool) -> Result<usize> {
        self.cleanup_stale_cache_with_progress(remotely_durable, None)
    }

    /// Progress- and cancellation-aware variant of `cleanup_stale_cache`.
    pub fn cleanup_stale_cache_with_progress(
        &self,
        remotely_durable: bool,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<usize> {
        if let Some(p) = progress {
            p.check_cancelled("Cache cleanup")?;
            p.report(5, "Validating cache cleanup preconditions");
        }
        if !remotely_durable {
            return Err(anyhow!(
                "Cannot run cache cleanup: remote durability is not confirmed"
            ));
        }

        if self.tar_reader.is_offline() || !self.vault_dir.exists() {
            return Err(anyhow!(
                "Cannot run cache cleanup while offline: full live references and remote durability cannot be verified"
            ));
        }

        let cache = match self.layer_cache() {
            Some(c) => c,
            None => return Ok(0),
        };

        let heads_dir = self.vault_dir.join("heads");
        if !heads_dir.exists() {
            return Err(anyhow!(
                "Cannot run cache cleanup: heads directory {:?} does not exist",
                heads_dir
            ));
        }

        let mut head_entries = Vec::new();
        for entry in std::fs::read_dir(&heads_dir).with_context(|| {
            format!("Cannot read heads directory {:?}", heads_dir)
        })? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if let Some(view_name) = fname.strip_suffix(".head.enc") {
                head_entries.push(view_name.to_string());
            }
        }

        if head_entries.is_empty() {
            return Err(anyhow!(
                "Cannot run cache cleanup: no view heads found in {:?}",
                heads_dir
            ));
        }

        let mut active_layers = std::collections::BTreeSet::new();

        // 1. Fully load and authenticate every view head; abort on any failure (fail-closed)
        let head_count = head_entries.len().max(1);
        for (idx_i, view_name) in head_entries.into_iter().enumerate() {
            if let Some(p) = progress {
                p.check_cancelled("Cache cleanup")?;
                let pct = 15u8.saturating_add((((idx_i + 1) * 55) / head_count) as u8);
                p.report(pct, "Scanning live view references");
            }
            let head = ViewHead::load(&self.vault_dir, &view_name, &self.master_key)
                .with_context(|| format!("Failed to load or authenticate view head '{view_name}'"))?;
            if let Some(ref hid) = head.head_layer_id {
                // 2. Fully load and authenticate reachable DAG; abort on any failure
                let dag = LayerDag::load_reachable_with_cache(
                    &self.vault_dir,
                    &self.master_key,
                    &[hid.clone()],
                    Some(cache.as_ref()),
                )
                .with_context(|| format!("Failed to load reachable DAG from head '{view_name}' ({hid})"))?;

                // 3. Include both DAG layer IDs and all cross-layer blob_layer_id references
                for (lid, idx) in dag.layers {
                    active_layers.insert(lid);
                    for entry in idx.entries {
                        active_layers.insert(entry.blob_layer_id);
                    }
                }
            }
        }

        // 4. For unreferenced cached layers, verify per-layer provider remote durability before evicting
        let cached = cache.list_cached_layers()?;
        let mut evicted_count = 0;

        for id in cached {
            if let Some(p) = progress {
                p.check_cancelled("Cache cleanup")?;
            }
            if active_layers.contains(&id) {
                continue; // Live DAG or blob reference
            }
            if cache.has_open_handles(&id) {
                continue; // Protected by active open file handle
            }

            // Verify per-layer provider remote durability: candidate layer must be confirmed remotely durable!
            if !cache.is_remotely_durable(&id) {
                // Unsynced, unconfirmed, or local-only layer: do NOT evict!
                continue;
            }

            if cache.evict_layer(&id, true).is_ok() {
                evicted_count += 1;
            }
        }

        // 5. In Mode B (cloud-backed remote provider), also prune stale/consolidated layer files
        //    from the local mirror (`vault_dir/layers/`) that are no longer referenced by any live view.
        if let Some(provider) = self.remote_provider() {
            if provider.confirms_cloud_durability() {
                let vault_layers_dir = self.vault_dir.join("layers");
                let mut removed_mirror_ids = HashSet::new();
                if let Ok(entries) = std::fs::read_dir(&vault_layers_dir) {
                    for entry in entries.flatten() {
                        let fname = entry.file_name().to_string_lossy().to_string();
                        let Some(lid) = fname
                            .strip_suffix(".tar")
                            .or_else(|| fname.strip_suffix(".idx.enc"))
                        else {
                            continue;
                        };
                        if active_layers.contains(lid) || cache.has_open_handles(lid) {
                            continue;
                        }
                        let safe_to_prune = cache.is_remotely_durable(lid)
                            || lid.starts_with("compact_")
                            || matches!(provider.verify_remote_durability(lid), Ok(false));
                        if !safe_to_prune {
                            continue;
                        }
                        if std::fs::remove_file(entry.path()).is_ok() {
                            removed_mirror_ids.insert(lid.to_string());
                        }
                    }
                }
                if !removed_mirror_ids.is_empty() {
                    self.tar_reader.clear_tar_pool();
                    evicted_count += removed_mirror_ids.len();
                }
            }
        }

        if let Some(p) = progress {
            p.report(100, "Cache cleanup complete");
        }
        Ok(evicted_count)
    }

    /// Safely cleans up stale mount leases on the remote provider:
    /// - Expired leases are removed regardless of machine/client identity.
    /// - Unexpired leases belonging to other machines are strictly protected and NEVER deleted.
    /// - Unexpired leases belonging to this machine are checked for active session ownership:
    ///   only leases belonging to proven dead sessions (verified via advisory file lock) are removed;
    ///   concurrent live sessions in the same process or another process are strictly preserved.
    pub fn cleanup_stale_mounts(&self, provider: &dyn crate::provider::RemoteStorageProvider) -> Result<usize> {
        let views = match provider.list_remote_views() {
            Ok(v) => v,
            Err(_) => return Ok(0),
        };
        let mut cleaned = 0;
        let sessions_dir = self.cache_root.join("sessions");

        for view in views {
            let mounts = match provider.list_mounts(&view, true) {
                Ok(m) => m,
                Err(_) => continue,
            };
            for m in mounts {
                // Rule 1: Expired leases can be cleaned up regardless of device
                if m.is_expired() {
                    if provider.remove_mount(&view, &m.mount_id).unwrap_or(false) {
                        cleaned += 1;
                    }
                    continue;
                }

                // Rule 2: If unexpired, only clean up if it belongs to THIS machine
                let is_this_machine = m.machine_id.as_deref() == Some(&self.machine_id)
                    || m.client_id.starts_with(&format!("{}__", self.machine_id))
                    || m.client_id.starts_with(&format!("{}_", self.machine_id));

                if !is_this_machine {
                    // Belongs to another device/machine: NEVER delete still-active leases!
                    continue;
                }

                // Rule 3: On this machine, don't delete our own current session's leases
                if m.session_id.as_deref() == Some(&self.session_id) || m.client_id == self.client_id {
                    continue;
                }

                // Rule 4: For other sessions on this machine, verify if the session is dead
                let session_name = if let Some(ref sid) = m.session_id {
                    sid.clone()
                } else if let Some(stripped) = m.client_id.strip_prefix(&format!("{}__", self.machine_id)) {
                    stripped.to_string()
                } else if let Some(stripped) = m.client_id.strip_prefix(&format!("{}_", self.machine_id)) {
                    stripped.to_string()
                } else {
                    m.client_id.clone()
                };

                // Try non-blocking flock acquisition on the session lockfile
                match crate::provider::ProcessLock::try_acquire(&sessions_dir, &session_name) {
                    Ok(Some(_dead_session_lock)) => {
                        // Successfully acquired the lock! That proves NO live manager is running this session!
                        if provider.remove_mount(&view, &m.mount_id).unwrap_or(false) {
                            cleaned += 1;
                        }
                    }
                    Ok(None) => {
                        // Lock is held by an active live manager on this machine: DO NOT remove!
                        continue;
                    }
                    Err(_) => {
                        // Inconclusive or error: fail safe, do NOT remove
                        continue;
                    }
                }
            }
        }
        Ok(cleaned)
    }
}
