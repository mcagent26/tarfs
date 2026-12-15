//! View reconciliation with the remote: reconcile on open/mount, pull, clone and head resync.

use super::*;

impl VaultManager {
    /// Finish or discard an interrupted remote head publication when a view is opened.
    /// A provider outage must not prevent opening (offline use); the durable pending record is
    /// retained and reconciled by the next snapshot, which fails closed until it can decide.
    pub(super) fn reconcile_on_open(view: &Arc<TarFsView>) {
        if let Err(e) = view.recover_pending_publication() {
            eprintln!(
                "tarfs: pending head publication for view '{}' not reconciled yet: {e:#}",
                view.view_name
            );
        }
    }

    /// Pull a published view head and reachable DAG metadata from a remote provider into the local vault.
    pub fn pull_view_from_provider(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<Arc<TarFsView>> {
        self.pull_view_from_provider_with_progress(view_name, provider, None)
    }

    /// Progress- and cancellation-aware variant of `pull_view_from_provider`.
    pub fn pull_view_from_provider_with_progress(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<Arc<TarFsView>> {
        validate_id("view name", view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Pull view")?;
            p.report(15, "Discovering remote view tips");
        }
        let tips = self.discover_remote_view_tips(view_name, provider)?;
        if tips.is_empty() {
            return Err(anyhow!(
                "View '{view_name}' has no published heads on remote provider '{}'",
                provider.provider_name()
            ));
        }

        let (_primary_id, primary_head) = &tips[0];

        // Download/cache remote tip layers BEFORE overwriting local ViewHead so cancellation
        // or download failure preserves any existing committed local ViewHead.
        self.ensure_remote_tip_layers_cached_with_progress(&tips[..1], provider, progress, 20, 90)?;

        if let Some(p) = progress {
            p.check_cancelled("Pull view")?;
            p.report(92, "Writing local view head");
        }

        let heads_dir = self.vault_dir.join("heads");
        create_dir_all_private(&heads_dir)?;
        let local_head_path = heads_dir.join(format!("{view_name}.head.enc"));
        let head_bytes = primary_head.encrypt_to_bytes(&self.master_key)?;
        atomic_write(&local_head_path, &head_bytes)?;

        if let Some(c) = self.layer_cache() {
            let _ = c.cache_view_head(&self.master_key, primary_head);
        }

        let view = TarFsView::open(
            self.vault_dir.clone(),
            self.cache_root.clone(),
            view_name,
            self.master_key.clone(),
            self.tar_reader.clone(),
        )?;
        if let Some(provider_arc) = self.remote_provider() {
            view.set_remote_provider(provider_arc);
        }
        view.set_client_identity_and_lock(&self.machine_id, &self.session_id, Some(self.session_lock.clone()));
        view.set_stream_mode(self.is_stream_mode());

        if tips.len() > 1 {
            let sibling_ids: Vec<String> = tips.iter().skip(1).map(|(id, _)| id.clone()).collect();
            view.set_sibling_tips(sibling_ids);
        }

        Self::reconcile_on_open(&view);
        let mut map = self.views.lock_or_recover();
        map.insert(view_name.to_string(), view.clone());
        Ok(view)
    }

    /// Zero-copy clone a mount point (`source_view` -> `new_view`).
    pub fn clone_view(&self, source_view: &str, new_view: &str) -> Result<Arc<TarFsView>> {
        self.clone_view_from(source_view, new_view, None)
    }

    pub fn clone_view_from(
        &self,
        source_view: &str,
        new_view: &str,
        from_layer_id: Option<&str>,
    ) -> Result<Arc<TarFsView>> {
        {
            let map = self.views.lock_or_recover();
            if map.contains_key(new_view) {
                return Err(anyhow!(
                    "Cannot clone view: view '{new_view}' is already active in VaultManager"
                ));
            }
        }
        let src = self.open_view(source_view)?;
        let cloned = src.clone_to_layer(new_view, from_layer_id)?;
        let mut map = self.views.lock_or_recover();
        map.insert(new_view.to_string(), cloned.clone());
        Ok(cloned)
    }

    /// Drop any stale local `heads/<view>.head.enc` and re-pull the view head from the remote provider.
    pub fn resync_view_head_from_remote(&self, view_name: &str) -> Result<()> {
        self.resync_view_head_from_remote_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `resync_view_head_from_remote`.
    pub fn resync_view_head_from_remote_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<()> {
        validate_id("view name", view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Resync view")?;
        }
        let provider = self
            .remote_provider()
            .ok_or_else(|| anyhow!("No remote storage provider configured"))?;
        self.pull_view_from_provider_with_progress(view_name, provider.as_ref(), progress)?;
        Ok(())
    }

    /// Reconcile local and remote state for `view_name` before mounting/reattaching:
    /// - In sync -> returns `"in_sync"`.
    /// - Local cleanly behind remote -> pulls missing remote layers and fast-forwards local head (`"pulled"`).
    /// - Local cleanly ahead of remote -> uploads missing local layers and publishes local head (`"pushed"`).
    /// - Diverged (or remote has multiple active tips) -> fails closed with a clear divergence error.
    pub fn reconcile_view_for_mount(&self, view_name: &str) -> Result<&'static str> {
        self.reconcile_view_for_mount_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `reconcile_view_for_mount`.
    pub fn reconcile_view_for_mount_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<&'static str> {
        validate_id("view name", view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Reconcile view")?;
            p.report(5, "Checking local and remote view state");
        }
        let Some(provider) = self.remote_provider() else {
            if let Some(p) = progress {
                p.report(100, "View in sync");
            }
            return Ok("in_sync");
        };

        let head_path = self.vault_dir.join("heads").join(format!("{view_name}.head.enc"));
        let local_head = if head_path.exists() {
            Some(ViewHead::load(&self.vault_dir, view_name, &self.master_key)?)
        } else {
            None
        };
        let local_hid = local_head.as_ref().and_then(|h| h.head_layer_id.clone());

        if let Some(p) = progress {
            p.check_cancelled("Reconcile view")?;
            p.report(15, "Discovering remote view tips");
        }
        let remote_tips = self
            .discover_remote_view_tips(view_name, provider.as_ref())
            .with_context(|| {
                format!(
                    "Cannot reconcile view '{view_name}' before mount: remote provider unreachable or unreadable"
                )
            })?;

        if remote_tips.len() > 1 {
            if let Err(e) = self.ensure_remote_tip_layers_cached_with_progress(
                &remote_tips,
                provider.as_ref(),
                progress,
                20,
                90,
            ) {
                if crate::provider::is_operation_cancelled(&e) {
                    return Err(e);
                }
            }
            let tip_ids: Vec<&str> = remote_tips.iter().map(|(id, _)| id.as_str()).collect();
            return Err(anyhow!(
                "View '{view_name}' has diverged on remote ({} active tips: {:?}). Merge remote tips or re-pull from cloud before mounting.",
                remote_tips.len(),
                tip_ids
            ));
        }

        if remote_tips.is_empty() {
            if let Some(ref l_hid) = local_hid {
                self.sync_view_dag_layers_to_provider_with_progress(
                    view_name,
                    provider.as_ref(),
                    progress,
                    20,
                    85,
                )?;
                if let Some(p) = progress {
                    p.check_cancelled("Reconcile view")?;
                    p.report(90, "Publishing local view head");
                }
                let head_bytes = local_head.as_ref().unwrap().encrypt_to_bytes(&self.master_key)?;
                provider.publish_view_head(view_name, l_hid, &head_bytes)?;
                if let Some(p) = progress {
                    p.report(100, "Pushed local view to remote");
                }
                return Ok("pushed");
            }
            if let Some(p) = progress {
                p.report(100, "View in sync");
            }
            return Ok("in_sync");
        }

        let (remote_tip_id, remote_head) = &remote_tips[0];
        let remote_hid = remote_head.head_layer_id.clone();

        if local_hid == remote_hid {
            if remote_hid.is_some() {
                self.ensure_remote_tip_layers_cached_with_progress(
                    &remote_tips,
                    provider.as_ref(),
                    progress,
                    20,
                    95,
                )?;
            }
            if let Some(p) = progress {
                p.report(100, "View in sync");
            }
            return Ok("in_sync");
        }

        let Some(ref l_hid) = local_hid else {
            // Local has no head yet -> pull from remote.
            self.resync_view_head_from_remote_with_progress(view_name, progress)?;
            if let Some(p) = progress {
                p.report(100, "Pulled remote view");
            }
            return Ok("pulled");
        };

        let Some(ref r_hid) = remote_hid else {
            // Remote tip is empty genesis while local has commits -> push local.
            self.sync_view_dag_layers_to_provider_with_progress(
                view_name,
                provider.as_ref(),
                progress,
                20,
                85,
            )?;
            if let Some(p) = progress {
                p.check_cancelled("Reconcile view")?;
                p.report(90, "Publishing local view head");
            }
            let head_bytes = local_head.as_ref().unwrap().encrypt_to_bytes(&self.master_key)?;
            provider.publish_view_head(view_name, l_hid, &head_bytes)?;
            if let Some(p) = progress {
                p.report(100, "Pushed local view to remote");
            }
            return Ok("pushed");
        };

        // Check if local is cleanly ahead of remote (remote tip is in local head's ancestry).
        let local_dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[l_hid.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )
        .ok();
        let local_ahead = local_dag
            .as_ref()
            .map(|d| d.layers.contains_key(r_hid))
            .unwrap_or(false)
            || local_head
                .as_ref()
                .map(|h| h.parent_heads.iter().any(|p| p == r_hid || p == remote_tip_id))
                .unwrap_or(false);
        if local_ahead {
            self.sync_view_dag_layers_to_provider_with_progress(
                view_name,
                provider.as_ref(),
                progress,
                20,
                85,
            )?;
            if let Some(p) = progress {
                p.check_cancelled("Reconcile view")?;
                p.report(90, "Publishing local view head");
            }
            let head_bytes = local_head.as_ref().unwrap().encrypt_to_bytes(&self.master_key)?;
            provider.publish_view_head(view_name, l_hid, &head_bytes)?;
            if let Some(p) = progress {
                p.report(100, "Pushed local view to remote");
            }
            return Ok("pushed");
        }

        // Check if local is cleanly behind remote (local head is an ancestor of remote tip in DAG or head chain).
        let local_behind = self
            .is_layer_ancestor_via_provider(l_hid, r_hid, provider.as_ref())
            .unwrap_or(false)
            || self
                .prove_subsumption(view_name, l_hid, remote_tip_id)
                .is_ok();
        if local_behind {
            self.resync_view_head_from_remote_with_progress(view_name, progress)?;
            if let Some(p) = progress {
                p.report(100, "Pulled remote view");
            }
            return Ok("pulled");
        }

        // Diverged: cache remote tip layers so Merge Remote can run immediately, and block mount.
        if let Err(e) = self.ensure_remote_tip_layers_cached_with_progress(
            &remote_tips,
            provider.as_ref(),
            progress,
            20,
            90,
        ) {
            if crate::provider::is_operation_cancelled(&e) {
                return Err(e);
            }
        }
        Err(anyhow!(
            "View '{view_name}' has diverged from remote (local head: '{l_hid}', remote head: '{r_hid}'). Merge remote into local, save as a new view, or re-pull from cloud before mounting."
        ))
    }

    /// Best-effort sync of `view_name` with the remote provider, for refresh/list actions.
    ///
    /// - Not mounted: reconciles like a mount would (fast-forwards a cleanly-behind head,
    ///   pushes a cleanly-ahead one). Divergence is left for the caller's normal error path.
    /// - Mounted: the live head must not move underneath the mount, so only remote tips are
    ///   discovered and cached (they surface as sibling tips for "Merge remote").
    ///
    /// Returns a short status string; provider outages and divergence are not errors here.
    pub fn sync_view_with_remote_best_effort(&self, view_name: &str, mounted: bool) -> &'static str {
        if self.remote_provider().is_none() {
            return "no_remote";
        }
        if mounted {
            return match self.open_view(view_name) {
                Ok(view) if !view.sibling_tips().is_empty() => "remote_ahead",
                Ok(_) => "in_sync",
                Err(_) => "unavailable",
            };
        }
        match self.reconcile_view_for_mount(view_name) {
            Ok(status) => status,
            Err(_) => "unavailable",
        }
    }

    /// Verify fail-closed that `view_name` is in sync with the configured remote provider.
    pub fn ensure_view_in_sync(&self, view_name: &str) -> Result<()> {
        validate_id("view name", view_name)?;
        let Some(provider) = self.remote_provider() else {
            return Ok(());
        };
        verify_view_in_sync(&self.vault_dir, &self.master_key, view_name, provider.as_ref())
    }
}

pub(crate) fn verify_view_in_sync(
    vault_dir: &Path,
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
) -> Result<()> {
    validate_id("view name", view_name)?;
    let head_path = vault_dir.join("heads").join(format!("{view_name}.head.enc"));
    let local_hid = if head_path.exists() {
        ViewHead::load(vault_dir, view_name, master_key)?.head_layer_id
    } else {
        None
    };

    let remote_tips = discover_remote_view_tips_with_key(master_key, view_name, provider)
        .with_context(|| {
            format!(
                "Cannot verify remote sync status for view '{view_name}': remote provider unreachable or unreadable"
            )
        })?;

    if remote_tips.len() > 1 {
        let tip_ids: Vec<&str> = remote_tips.iter().map(|(id, _)| id.as_str()).collect();
        return Err(anyhow!(
            "View '{view_name}' is out of sync: remote has {} diverged active tips {:?}; resolve or re-pull before continuing",
            remote_tips.len(),
            tip_ids
        ));
    }

    let remote_hid = remote_tips
        .first()
        .and_then(|(_, vh)| vh.head_layer_id.clone());

    if local_hid != remote_hid {
        return Err(anyhow!(
            "View '{view_name}' is out of sync with remote (local head: {:?}, remote head: {:?}); the remote has newer changes. If the view is mounted, unmount it, then re-pull the remote head (or mount it again, which reconciles automatically); if you also have local changes, merge remote instead",
            local_hid,
            remote_hid
        ));
    }
    Ok(())
}

pub(crate) fn verify_view_in_sync_for_snapshot(
    vault_dir: &Path,
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
    pending_merge_parent: Option<&str>,
) -> Result<()> {
    validate_id("view name", view_name)?;
    let head_path = vault_dir.join("heads").join(format!("{view_name}.head.enc"));
    let local_hid = if head_path.exists() {
        ViewHead::load(vault_dir, view_name, master_key)?.head_layer_id
    } else {
        None
    };

    let remote_tips = discover_remote_view_tips_with_key(master_key, view_name, provider)
        .with_context(|| {
            format!(
                "Cannot verify remote sync status for view '{view_name}': remote provider unreachable or unreadable"
            )
        })?;

    if remote_tips.len() > 1 {
        // Allow committing a merge snapshot that resolves one of the remote tips.
        if let Some(mp) = pending_merge_parent {
            if remote_tips
                .iter()
                .any(|(tid, vh)| tid == mp || vh.head_layer_id.as_deref() == Some(mp))
            {
                return Ok(());
            }
        }
        let tip_ids: Vec<&str> = remote_tips.iter().map(|(id, _)| id.as_str()).collect();
        return Err(anyhow!(
            "View '{view_name}' is out of sync: remote has {} diverged active tips {:?}; merge or re-pull before snapshotting",
            remote_tips.len(),
            tip_ids
        ));
    }

    let remote_hid = remote_tips
        .first()
        .and_then(|(_, vh)| vh.head_layer_id.clone());

    if local_hid != remote_hid {
        if let (Some(mp), Some(ref rh)) = (pending_merge_parent, &remote_hid) {
            if mp == rh {
                return Ok(());
            }
        }
        return Err(anyhow!(
            "View '{view_name}' is out of sync with remote (local head: {:?}, remote head: {:?}); the remote has newer changes. Unmount the view and re-pull the remote head (or mount it again), merge remote if you also have local changes, or save as a new view",
            local_hid,
            remote_hid
        ));
    }
    Ok(())
}
