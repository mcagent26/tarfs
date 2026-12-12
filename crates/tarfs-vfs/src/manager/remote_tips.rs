//! Remote view tip discovery, subsumption proofs and head pruning.

use super::*;

impl VaultManager {
    /// Refresh remote tips for an active view, preserving the local mounted image while surfacing unmerged tips.
    pub fn refresh_remote_tips_for_view(
        &self,
        view: &Arc<TarFsView>,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<Vec<String>> {
        let tips = match self.discover_remote_view_tips(view_name, provider) {
            Ok(t) => t,
            Err(e) => {
                if is_provider_unavailable(&e) {
                    return Ok(Vec::new());
                }
                return Err(e);
            }
        };

        let local_head = view.head_layer_id();
        let mut unmerged_ids: Vec<String> = Vec::new();
        if let Some((primary_id, _)) = tips.first() {
            if Some(primary_id.as_str()) != local_head.as_deref() {
                self.ensure_remote_tip_layers_cached(&tips[..1], provider)?;
                unmerged_ids.push(primary_id.clone());
            }
        }
        for tip in tips.iter().skip(1) {
            if Some(tip.0.as_str()) == local_head.as_deref() {
                continue;
            }
            if self
                .ensure_remote_tip_layers_cached(std::slice::from_ref(tip), provider)
                .is_ok()
            {
                unmerged_ids.push(tip.0.clone());
            }
        }
        view.set_sibling_tips(unmerged_ids.clone());
        Ok(unmerged_ids)
    }

    /// Download missing `.idx.enc` and `.tar` files for discovered remote tips into the local vault/cache.
    pub(super) fn ensure_remote_tip_layers_cached(
        &self,
        tips: &[(String, ViewHead)],
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        self.ensure_remote_tip_layers_cached_with_progress(tips, provider, None, 0, 100)
    }

    pub(super) fn ensure_remote_tip_layers_cached_with_progress(
        &self,
        tips: &[(String, ViewHead)],
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::TaskProgress>,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<()> {
        let mut queue: Vec<String> = tips
            .iter()
            .filter_map(|(_, h)| h.head_layer_id.clone())
            .collect();
        let mut visited = HashSet::new();
        let transfer = progress.map(|p| {
            p.transfer_progress(start_pct, end_pct, "Downloading remote layers")
        });

        while let Some(layer_id) = queue.pop() {
            if let Some(p) = progress {
                p.check_cancelled("Remote layer download")?;
            }
            if !visited.insert(layer_id.clone()) {
                continue;
            }
            let local_idx = self.vault_dir.join("layers").join(format!("{layer_id}.idx.enc"));
            let local_tar = self.vault_dir.join("layers").join(format!("{layer_id}.tar"));
            let mut downloaded_idx = false;

            if !local_idx.exists() {
                if let Some(idx_bytes) = provider.get_layer_idx(&layer_id)? {
                    create_dir_all_private(&self.vault_dir.join("layers"))?;
                    atomic_write(&local_idx, &idx_bytes)?;
                    downloaded_idx = true;
                }
            }

            if !self.is_stream_mode() && !local_tar.exists() {
                let tmp_tar = temp_sibling(&local_tar);
                let res = (|| -> Result<()> {
                    let mut out = create_new_private(&tmp_tar)?;
                    let found = provider.get_layer_tar_stream_with_progress(
                        &layer_id,
                        &mut out,
                        transfer.as_ref(),
                    )?;
                    if !found {
                        return Err(anyhow!(
                            "Missing remote .tar layer '{layer_id}' while caching remote tip"
                        ));
                    }
                    out.sync_all()?;
                    commit_temp(&tmp_tar, &local_tar, false)?;
                    Ok(())
                })();
                cleanup_on_err(res, &[&tmp_tar])?;
            }

            if provider.confirms_cloud_durability() && provider.verify_remote_durability(&layer_id)? {
                if let Some(ref cache) = self.layer_cache() {
                    cache.mark_remotely_durable(&layer_id)?;
                }
            }

            let idx = if self.is_stream_mode() {
                match load_layer_index(&self.vault_dir, &self.master_key, &layer_id) {
                    Ok(idx) => idx,
                    Err(e) => {
                        if downloaded_idx {
                            let _ = std::fs::remove_file(&local_idx);
                        }
                        return Err(e);
                    }
                }
            } else {
                load_layer_index_with_recovery(&self.vault_dir, &self.master_key, &layer_id)?
            };
            for p in idx.parents {
                if !visited.contains(&p) {
                    queue.push(p);
                }
            }
            for entry in idx.entries {
                if !entry.blob_layer_id.is_empty() && !visited.contains(&entry.blob_layer_id) {
                    queue.push(entry.blob_layer_id);
                }
            }
        }
        Ok(())
    }

    /// Explicitly refresh and discover remote DAG tips for a view from the remote provider.
    pub fn refresh_remote_tips(&self, view_name: &str) -> Result<Vec<String>> {
        let view = self.open_view(view_name)?;
        if let Some(provider) = self.remote_provider() {
            self.refresh_remote_tips_for_view(&view, view_name, provider.as_ref())
        } else {
            Ok(Vec::new())
        }
    }

    /// Discover all active DAG tips for a view published on the remote provider.
    ///
    /// Reads and authenticates all published heads under `heads/<view>/` using the vault's master key,
    /// verifies binding of each authenticated head to its published path ID (with genesis rule),
    /// fails closed if any listed head is missing or unreadable, evaluates parent references, and
    /// returns all heads that are not referenced as parents by any other head in the view.
    pub fn discover_remote_view_tips(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<Vec<(String, ViewHead)>> {
        discover_remote_view_tips_with_key(&self.master_key, view_name, provider)
    }

    /// Prune subsumed ancestor heads on the remote provider for a view.
    ///
    /// Validates the authenticated head DAG, verifies that each candidate head is a true ancestor
    /// of an active tip (and not an active tip itself), and deletes only heads that are verified
    /// subsumed by an active tip and not protected by an active, unexpired mount.
    pub fn prune_subsumed_heads(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<usize> {
        prune_subsumed_heads_with_key(&self.master_key, view_name, provider)
    }

    /// Prove that `candidate_head` is an authenticated ancestor of `retained_tip_id` in `view_name`.
    /// Returns `SubsumptionProof` on success, or an error if ancestry cannot be verified.
    pub fn prove_subsumption(
        &self,
        view_name: &str,
        candidate_head: &str,
        retained_tip_id: &str,
    ) -> Result<crate::provider::SubsumptionProof> {
        let provider = self
            .remote_provider()
            .ok_or_else(|| anyhow!("Remote provider required to verify subsumption"))?;

        if candidate_head == retained_tip_id {
            return Err(anyhow!("Candidate cannot be its own retained tip"));
        }

        let head_ids = provider.list_view_heads(view_name)?;
        let mut heads_map = HashMap::new();
        for id in &head_ids {
            let bytes = provider
                .get_view_head_by_id(view_name, id)?
                .ok_or_else(|| anyhow!("Head '{id}' missing on remote provider"))?;
            let head = ViewHead::decrypt_from_bytes(&self.master_key, view_name, &bytes)?;
            heads_map.insert(id.clone(), head);
        }

        if !heads_map.contains_key(candidate_head) {
            return Err(anyhow!("Candidate head '{candidate_head}' not found on provider"));
        }
        if !heads_map.contains_key(retained_tip_id) {
            return Err(anyhow!("Retained tip '{retained_tip_id}' not found on provider"));
        }

        let mut visited = HashSet::new();
        let mut queue = vec![retained_tip_id.to_string()];
        let mut is_ancestor = false;
        while let Some(curr) = queue.pop() {
            if let Some(h) = heads_map.get(&curr) {
                for p in &h.parent_heads {
                    if p == candidate_head || h.head_layer_id.as_deref() == Some(candidate_head) {
                        is_ancestor = true;
                        break;
                    }
                    if visited.insert(p.clone()) {
                        queue.push(p.clone());
                    }
                }
            }
            if is_ancestor {
                break;
            }
        }

        if is_ancestor {
            Ok(crate::provider::SubsumptionProof::new(
                view_name,
                candidate_head,
                retained_tip_id,
            ))
        } else {
            Err(anyhow!(
                "Candidate '{candidate_head}' is not an ancestor of '{retained_tip_id}'"
            ))
        }
    }
}

pub(crate) fn discover_remote_view_tips_with_key(
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
) -> Result<Vec<(String, ViewHead)>> {
    validate_id("view name", view_name)?;
    let head_ids = provider.list_view_heads(view_name)?;
    if head_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut heads_map: HashMap<String, ViewHead> = HashMap::new();
    let mut parent_set: HashSet<String> = HashSet::new();

    for id in &head_ids {
        let bytes = provider.get_view_head_by_id(view_name, id)?.ok_or_else(|| {
            anyhow::Error::from(crate::provider::RemoteStorageError::Integrity(format!(
                "Listed head '{id}' for view '{view_name}' is missing or unreadable on remote provider"
            )))
        })?;
        let head = ViewHead::decrypt_from_bytes(master_key, view_name, &bytes).map_err(|e| {
            anyhow::Error::from(crate::provider::RemoteStorageError::Integrity(format!(
                "Failed to authenticate view head '{id}' for view '{view_name}': {e:#}"
            )))
        })?;

        let expected_id = head.head_layer_id.as_deref().unwrap_or(view_name);
        if expected_id != id {
            let is_genesis_alias =
                head.head_layer_id.is_none() && (id == "genesis" || id == view_name);
            if !is_genesis_alias {
                return Err(anyhow::Error::from(crate::provider::RemoteStorageError::Integrity(format!(
                    "View head ID mismatch: remote file is '{id}.head' but decrypted head declares layer '{:?}' for view '{view_name}'",
                    head.head_layer_id
                ))));
            }
        }

        for p in &head.parent_heads {
            parent_set.insert(p.clone());
        }
        heads_map.insert(id.clone(), head);
    }

    let mut active_tips = Vec::new();
    for (id, head) in heads_map {
        let is_parent = parent_set.contains(&id)
            || head
                .head_layer_id
                .as_ref()
                .map(|lid| parent_set.contains(lid))
                .unwrap_or(false);
        if !is_parent {
            active_tips.push((id, head));
        }
    }

    // Once any non-empty head exists, empty genesis heads (head_layer_id == None) are
    // implicitly subsumed and must not be treated as a diverged sibling tip.
    if active_tips.iter().any(|(_, h)| h.head_layer_id.is_some()) {
        active_tips.retain(|(_, h)| h.head_layer_id.is_some());
    }

    active_tips.sort_by(|a, b| {
        b.1.generation
            .cmp(&a.1.generation)
            .then_with(|| b.1.updated_at.cmp(&a.1.updated_at))
    });
    Ok(active_tips)
}

pub(crate) fn prune_subsumed_heads_with_key(
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
) -> Result<usize> {
    validate_id("view name", view_name)?;
    let head_ids = provider.list_view_heads(view_name)?;
    if head_ids.len() <= 1 {
        return Ok(0);
    }

    let mut heads_map: HashMap<String, ViewHead> = HashMap::new();
    for id in &head_ids {
        let Some(bytes) = provider.get_view_head_by_id(view_name, id)? else {
            continue;
        };
        let head = ViewHead::decrypt_from_bytes(master_key, view_name, &bytes)?;
        heads_map.insert(id.clone(), head);
    }

    let active_tips = discover_remote_view_tips_with_key(master_key, view_name, provider)?;
    if active_tips.is_empty() {
        return Ok(0);
    }
    let active_tip_ids: HashSet<String> = active_tips.iter().map(|(id, _)| id.clone()).collect();
    let primary_non_empty_tip = active_tips
        .iter()
        .find(|(_, h)| h.head_layer_id.is_some())
        .map(|(id, _)| id.clone());

    let mut remaining: HashSet<String> = head_ids.iter().cloned().collect();
    let mut pruned = 0usize;
    loop {
        let mut made_progress = false;
        let snapshot_remaining: Vec<String> = remaining.iter().cloned().collect();
        for candidate_id in snapshot_remaining {
            if active_tip_ids.contains(&candidate_id) {
                continue;
            }
            let Some(candidate_head) = heads_map.get(&candidate_id) else {
                continue;
            };

            // Bridge-preservation invariant (bottom-up pruning):
            // Never delete a subsumed head while any of its own parent_heads still exist on the
            // remote (e.g., pinned by an active mount). Otherwise deleting the intermediate bridge
            // breaks the parent_heads chain and turns the older pinned head into a phantom active tip.
            let has_remaining_parent = candidate_head.parent_heads.iter().any(|p| {
                p != &candidate_id
                    && (remaining.contains(p)
                        || remaining.iter().any(|rid| {
                            rid != &candidate_id
                                && heads_map
                                    .get(rid)
                                    .and_then(|h| h.head_layer_id.as_deref())
                                    == Some(p.as_str())
                        }))
            });
            if has_remaining_parent {
                continue;
            }

            let retained_tip_opt = if candidate_head.head_layer_id.is_none() {
                primary_non_empty_tip.clone()
            } else {
                active_tips.iter().find_map(|(tip_id, _)| {
                    let mut visited = HashSet::new();
                    let mut queue = vec![tip_id.clone()];
                    while let Some(curr) = queue.pop() {
                        if let Some(h) = heads_map.get(&curr) {
                            for p in &h.parent_heads {
                                if p == &candidate_id
                                    || candidate_head.head_layer_id.as_deref() == Some(p.as_str())
                                {
                                    return Some(tip_id.clone());
                                }
                                if visited.insert(p.clone()) {
                                    queue.push(p.clone());
                                }
                            }
                        }
                    }
                    None
                })
            };

            if let Some(retained_tip_id) = retained_tip_opt {
                let proof = crate::provider::SubsumptionProof::new(
                    view_name,
                    &candidate_id,
                    &retained_tip_id,
                );
                if provider.trim_subsumed_head(view_name, &candidate_id, &retained_tip_id, &proof)? {
                    remaining.remove(&candidate_id);
                    pruned += 1;
                    made_progress = true;
                }
            }
        }
        if !made_progress {
            break;
        }
    }
    Ok(pruned)
}
