//! Layer compaction and unreferenced remote layer pruning.

use super::*;

impl VaultManager {
    /// Compact a selected contiguous suffix of `view_name` into its parent layer, provided the
    /// parent (and every absorbed layer) is not pointed to or shared by another view.
    pub fn compact_selected_layers(
        &self,
        view_name: &str,
        selected_layer_ids: &[String],
    ) -> Result<String> {
        self.compact_selected_layers_with_progress(view_name, selected_layer_ids, None)
    }

    /// Progress- and cancellation-aware variant of `compact_selected_layers`.
    pub fn compact_selected_layers_with_progress(
        &self,
        view_name: &str,
        selected_layer_ids: &[String],
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<String> {
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(5, "Validating compaction range");
        }
        if selected_layer_ids.is_empty() {
            return Err(anyhow!("Select at least one layer to compact"));
        }
        self.ensure_view_in_sync(view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(15, "Loading layer DAG");
        }
        let view = self.open_view(view_name)?;
        if view.dirty_count() > 0 {
            return Err(anyhow!(
                "Cannot compact view '{view_name}' while it has uncommitted CoW files"
            ));
        }
        let Some(head_id) = view.head_layer_id() else {
            return Err(anyhow!("View '{view_name}' has no layers to compact"));
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;

        let mut selected_set = HashSet::new();
        for id in selected_layer_ids {
            if !dag.layers.contains_key(id) {
                return Err(anyhow!("Layer '{id}' is not in view '{view_name}' history"));
            }
            selected_set.insert(id.clone());
        }

        let mut descendants_above_rev = Vec::new();
        let mut chain_rev = Vec::new();
        let mut extra_merge_parents = Vec::new();
        let mut cursor = Some(head_id.clone());
        let mut in_selected = false;
        while let Some(curr) = cursor {
            let idx = &dag.layers[&curr];
            if selected_set.contains(&curr) {
                if idx.parents.len() > 2 {
                    return Err(anyhow!(
                        "Cannot compact across layer '{curr}' ({} parents)",
                        idx.parents.len()
                    ));
                }
                if idx.parents.len() == 2 {
                    extra_merge_parents.push(idx.parents[1].clone());
                }
                in_selected = true;
                chain_rev.push(curr.clone());
            } else if in_selected {
                break;
            } else {
                if idx.parents.len() > 2 {
                    return Err(anyhow!(
                        "Cannot re-parent descendant layer '{curr}' ({} parents) above selected range",
                        idx.parents.len()
                    ));
                }
                descendants_above_rev.push(curr.clone());
            }
            cursor = idx.parents.first().cloned();
        }
        if chain_rev.len() != selected_set.len() {
            return Err(anyhow!(
                "Selected layers must form a contiguous linear chain in view '{view_name}'"
            ));
        }
        chain_rev.reverse();
        descendants_above_rev.reverse();

        let oldest_selected = &chain_rev[0];
        let newest_selected = chain_rev.last().unwrap().clone();
        let oldest_idx = &dag.layers[oldest_selected];
        let all_views = self.list_views()?;

        let (absorbed, mut new_parents) = if oldest_idx.parents.is_empty() {
            if chain_rev.len() < 2 {
                return Err(anyhow!(
                    "Selected root layer '{oldest_selected}' has no parent to compact into; select at least 2 layers"
                ));
            }
            (chain_rev, Vec::new())
        } else {
            let parent_id = oldest_idx.parents[0].clone();
            let parent_referenced_by_view = all_views
                .iter()
                .find(|vh| vh.head_layer_id.as_deref() == Some(parent_id.as_str()));
            if let Some(vh) = parent_referenced_by_view {
                if chain_rev.len() >= 2 {
                    // Preserve the parent layer pointed to by another view and squash only the selected layers on top of it.
                    (chain_rev, vec![parent_id])
                } else {
                    return Err(anyhow!(
                        "Cannot compact into parent layer '{parent_id}' because view '{}' points to it",
                        vh.view_name
                    ));
                }
            } else {
                let parent_idx = dag
                    .layers
                    .get(&parent_id)
                    .ok_or_else(|| anyhow!("Missing parent layer '{parent_id}'"))?;
                let mut list = vec![parent_id];
                list.extend(chain_rev);
                (list, parent_idx.parents.clone())
            }
        };

        let mut base_ancestors = HashSet::new();
        for np in &new_parents {
            for anc in dag.topological_order(np)? {
                base_ancestors.insert(anc);
            }
        }
        for ep in extra_merge_parents {
            if !base_ancestors.contains(&ep) && !new_parents.contains(&ep) {
                if new_parents.len() >= 2 {
                    return Err(anyhow!(
                        "Cannot compact: merge parent '{ep}' is outside base ancestry"
                    ));
                }
                new_parents.push(ep);
            }
        }

        let absorbed_set: HashSet<String> = absorbed.iter().cloned().collect();
        for other_head in &all_views {
            if other_head.view_name == view_name {
                continue;
            }
            if let Some(ref other_hid) = other_head.head_layer_id {
                let other_dag = LayerDag::load_reachable_with_cache(
                    &self.vault_dir,
                    &self.master_key,
                    &[other_hid.clone()],
                    self.layer_cache().map(|c| c.as_ref()),
                )?;
                for layer in other_dag.topological_order(other_hid)? {
                    if absorbed_set.contains(&layer) {
                        return Err(anyhow!(
                            "Cannot compact: view '{}' depends on layer '{layer}'",
                            other_head.view_name
                        ));
                    }
                }
            }
        }

        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(25, "Building compacted layer");
        }

        let target_tree = dag.materialize_tree(Some(&newest_selected))?;
        let mut net_entries: Vec<LayerEntry> = if new_parents.is_empty() {
            target_tree.into_values().collect()
        } else {
            let base_tree = dag.materialize_tree(Some(&new_parents[0]))?;
            let mut entries = Vec::new();
            for (path, entry) in &target_tree {
                if base_tree.get(path) != Some(entry) {
                    entries.push(entry.clone());
                }
            }
            for (path, base_entry) in &base_tree {
                if !target_tree.contains_key(path) {
                    entries.push(LayerEntry {
                        path: path.clone(),
                        kind: EntryKind::Whiteout,
                        mode: 0,
                        uid: 0,
                        gid: 0,
                        size: 0,
                        mtime_sec: base_entry.mtime_sec,
                        blob_layer_id: String::new(),
                        tar_offset: 0,
                        tar_length: 0,
                        file_id: [0u8; 16],
                        blake3_hex: String::new(),
                        symlink_target: None,
                        xattrs: HashMap::new(),
                    });
                }
            }
            entries
        };
        net_entries.sort_by(|a, b| a.path.cmp(&b.path));

        let now_dt = Utc::now();
        let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
        let new_layer_id = format!("compact_{}_{}", now_dt.format("%Y%m%d%H%M%S"), short_uuid);
        let msg = format!("Compacted {} layer(s)", absorbed.len());

        compact_layers_with_parents(
            &self.vault_dir,
            &self.master_key,
            &new_layer_id,
            new_parents,
            view_name,
            &msg,
            &now_dt.to_rfc3339(),
            net_entries,
        )?;

        let mut new_layer_ids = vec![new_layer_id.clone()];
        let mut current_head_id = new_layer_id;
        for desc_id in &descendants_above_rev {
            if let Some(p) = progress {
                if let Err(e) = p.check_cancelled("Compaction") {
                    if let Err(cleanup_err) = self.remove_local_layer_files_strict(&new_layer_ids) {
                        return Err(e.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                    }
                    return Err(e);
                }
            }
            let desc_idx = &dag.layers[desc_id];
            let desc_new_id = format!(
                "compact_{}_{}",
                Utc::now().format("%Y%m%d%H%M%S"),
                &Uuid::new_v4().simple().to_string()[..8]
            );
            let mut desc_parents = vec![current_head_id.clone()];
            if let Some(second_parent) = desc_idx.parents.get(1) {
                if second_parent != &current_head_id {
                    desc_parents.push(second_parent.clone());
                }
            }
            compact_layers_with_parents(
                &self.vault_dir,
                &self.master_key,
                &desc_new_id,
                desc_parents,
                view_name,
                &desc_idx.message,
                &desc_idx.created_at,
                desc_idx.entries.clone(),
            )?;
            new_layer_ids.push(desc_new_id.clone());
            current_head_id = desc_new_id;
        }

        let prev_gen = ViewHead::load(&self.vault_dir, view_name, &self.master_key)
            .map(|h| h.generation)
            .unwrap_or(0);
        let new_head = ViewHead {
            view_name: view_name.to_string(),
            head_layer_id: Some(current_head_id.clone()),
            parent_heads: vec![head_id],
            generation: prev_gen.saturating_add(1),
            updated_at: Utc::now().to_rfc3339(),
        };

        let mut candidate_obsolete = absorbed;
        candidate_obsolete.extend(descendants_above_rev);
        if let Some(p) = progress {
            p.report(45, "Publishing compacted view");
        }
        self.commit_and_prune_compacted_view_with_progress(
            view_name,
            &new_head,
            &new_layer_ids,
            &candidate_obsolete,
            progress,
        )?;
        if let Some(p) = progress {
            p.report(100, "Compaction complete");
        }

        Ok(current_head_id)
    }

    pub(super) fn remove_local_layer_files_strict(&self, layer_ids: &[String]) -> Result<()> {
        let layers_dir = self.vault_dir.join("layers");
        let mut errors = Vec::new();
        for lid in layer_ids {
            for ext in ["tar", "idx.enc"] {
                let p = layers_dir.join(format!("{lid}.{ext}"));
                if let Err(e) = crate::provider::safe_remove_file(&p) {
                    errors.push(format!("{e:#}"));
                }
            }
        }
        self.tar_reader.clear_tar_pool();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }

    pub(super) fn commit_and_prune_compacted_view_with_progress(
        &self,
        view_name: &str,
        new_head: &ViewHead,
        new_layer_ids: &[String],
        candidate_obsolete_ids: &[String],
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<()> {
        if let Some(provider) = self.remote_provider() {
            let mut uploaded_remote_layers = Vec::new();
            let mut head_publish_attempted = false;
            let head_id = new_head.head_layer_id.as_deref().unwrap_or(view_name).to_string();
            let publish_res = (|| -> Result<()> {
                let total = new_layer_ids.len().max(1);
                for (i, lid) in new_layer_ids.iter().enumerate() {
                    if let Some(p) = progress {
                        p.check_cancelled("Compaction upload")?;
                    }
                    let start = 45u8.saturating_add(((i * 35) / total) as u8);
                    let end = 45u8.saturating_add((((i + 1) * 35) / total) as u8);
                    let tp = progress.map(|p| p.transfer_progress(start, end, "Uploading compacted layer"));
                    // Record the unique unpublished candidate ID before calling sync_layer_to_provider_with_progress
                    // so rollback deletes it even if cancellation/durability check fails after upload completes.
                    uploaded_remote_layers.push(lid.clone());
                    self.sync_layer_to_provider_with_progress(lid, provider.as_ref(), tp.as_ref())?;
                }
                if let Some(p) = progress {
                    p.check_cancelled("Compaction publish")?;
                    p.report(82, "Publishing compacted view head");
                }
                let head_bytes = new_head.encrypt_to_bytes(&self.master_key)?;
                head_publish_attempted = true;
                provider.publish_view_head(view_name, &head_id, &head_bytes)?;
                uploaded_remote_layers.clear();
                let _ = self.prune_subsumed_heads(view_name, provider.as_ref());
                Ok(())
            })();
            if let Err(e) = publish_res {
                // If head publication was attempted, verify whether the head actually landed on
                // the remote provider before deleting any layers. Only delete when confirmed absent.
                let safe_to_delete = if head_publish_attempted {
                    match provider.get_view_head_by_id(view_name, &head_id) {
                        Ok(None) => true,
                        Ok(Some(_)) => {
                            if let Err(save_err) = new_head.save(&self.vault_dir, &self.master_key) {
                                return Err(e.context(format!(
                                    "Remote compacted view head was published before error, and saving recovered local head failed: {save_err:#}"
                                )));
                            }
                            let existing_view = self.views.lock_or_recover().get(view_name).cloned();
                            if let Some(view) = existing_view {
                                if let Err(reload_err) = view.reload_committed_head(new_head.clone()) {
                                    return Err(e.context(format!(
                                        "Remote compacted view head was published before error, and refreshing cached view failed: {reload_err:#}"
                                    )));
                                }
                            } else if let Err(open_err) = self.open_view(view_name) {
                                return Err(e.context(format!(
                                    "Remote compacted view head was published before error, and reopening view failed: {open_err:#}"
                                )));
                            }
                            return Err(e.context(
                                "Remote compacted view head was published before error; retained compacted layers and refreshed local head for recovery"
                            ));
                        }
                        Err(check_err) => {
                            return Err(e.context(format!(
                                "Remote compacted view head publication status is uncertain ({check_err:#}); retained local and remote compacted layers to prevent data loss"
                            )));
                        }
                    }
                } else {
                    true
                };

                if safe_to_delete {
                    let mut cleanup_errors = Vec::new();
                    if let Err(local_err) = self.remove_local_layer_files_strict(new_layer_ids) {
                        cleanup_errors.push(format!("{local_err:#}"));
                    }
                    for lid in &uploaded_remote_layers {
                        if let Err(remote_err) = provider.delete_layer(lid) {
                            cleanup_errors.push(format!(
                                "Failed to delete unpublished remote layer '{lid}': {remote_err:#}"
                            ));
                        }
                    }
                    if !cleanup_errors.is_empty() {
                        return Err(e.context(format!(
                            "Rollback cleanup also failed: {}",
                            cleanup_errors.join("; ")
                        )));
                    }
                }
                return Err(e);
            }
        } else if let Some(p) = progress {
            if let Err(e) = p.check_cancelled("Compaction commit") {
                if let Err(cleanup_err) = self.remove_local_layer_files_strict(new_layer_ids) {
                    return Err(e.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                }
                return Err(e);
            }
        }

        if let Some(p) = progress {
            p.report(88, "Saving compacted local head");
        }

        new_head.save(&self.vault_dir, &self.master_key)?;
        self.views.lock_or_recover().remove(view_name);
        self.open_view(view_name)?;

        let mut live_ids = HashSet::new();
        let views = self.list_views()?;
        let mut head_ids: Vec<String> = views
            .iter()
            .filter_map(|v| v.head_layer_id.clone())
            .collect();
        if let Some(provider) = self.remote_provider() {
            for v in &views {
                if let Ok(mounts) = provider.list_mounts(&v.view_name, false) {
                    for m in mounts {
                        if let Ok(Some(bytes)) =
                            provider.get_view_head_by_id(&v.view_name, &m.base_head_id)
                        {
                            if let Ok(h) =
                                ViewHead::decrypt_from_bytes(&self.master_key, &v.view_name, &bytes)
                            {
                                if let Some(hid) = h.head_layer_id {
                                    if !head_ids.contains(&hid) {
                                        head_ids.push(hid);
                                    }
                                }
                            }
                        } else if !head_ids.contains(&m.base_head_id) {
                            head_ids.push(m.base_head_id);
                        }
                    }
                }
            }
        }
        if !head_ids.is_empty() {
            let dag = LayerDag::load_reachable_with_cache(
                &self.vault_dir,
                &self.master_key,
                &head_ids,
                self.layer_cache().map(|c| c.as_ref()),
            )?;
            for (lid, idx) in &dag.layers {
                live_ids.insert(lid.clone());
                for entry in &idx.entries {
                    if !entry.blob_layer_id.is_empty() {
                        live_ids.insert(entry.blob_layer_id.clone());
                    }
                }
            }
        }

        let layers_dir = self.vault_dir.join("layers");
        let provider_opt = self.remote_provider();
        let mut deleted_any_local = false;
        for old_id in candidate_obsolete_ids {
            if live_ids.contains(old_id) {
                continue;
            }
            if let Some(ref provider) = provider_opt {
                provider.delete_layer(old_id)?;
            }
            for ext in ["tar", "idx.enc"] {
                let p = layers_dir.join(format!("{old_id}.{ext}"));
                if p.exists() && std::fs::remove_file(&p).is_ok() {
                    deleted_any_local = true;
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(&layers_dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                let lid_opt = fname
                    .strip_suffix(".tar")
                    .or_else(|| fname.strip_suffix(".idx.enc"));
                if let Some(lid) = lid_opt {
                    if lid.starts_with("compact_") && !live_ids.contains(lid) {
                        if std::fs::remove_file(entry.path()).is_ok() {
                            deleted_any_local = true;
                        }
                    }
                }
            }
        }
        if deleted_any_local {
            self.tar_reader.clear_tar_pool();
        }
        if let Err(e) = self.prune_unreferenced_remote_layers(new_layer_ids) {
            eprintln!("tarfs-vfs: skipping unreferenced remote layer GC after compaction: {e}");
        }
        Ok(())
    }

    /// Garbage-collect any remote layers (and matching local copies) that are no longer
    /// reachable from any local view head, any remote view's active tips, or any active
    /// remote mount's `base_head_id`.
    ///
    /// Fail-closed: if any remote view, tip, mount head, or reachable layer index cannot
    /// be listed or authenticated, returns an error without deleting anything.
    pub fn prune_unreferenced_remote_layers(&self, extra_live_ids: &[String]) -> Result<usize> {
        let Some(provider) = self.remote_provider() else {
            return Ok(0);
        };
        let Some(remote_layers) = provider.list_remote_layers()? else {
            return Ok(0);
        };
        if remote_layers.is_empty() {
            return Ok(0);
        }

        let mut root_layer_ids: HashSet<String> = HashSet::new();
        for id in extra_live_ids {
            root_layer_ids.insert(id.clone());
        }
        for vh in self.list_views_local()? {
            if let Some(hid) = vh.head_layer_id {
                root_layer_ids.insert(hid);
            }
        }
        for rv in provider.list_remote_views()? {
            for (_tip_id, tip) in self.discover_remote_view_tips(&rv, provider.as_ref())? {
                if let Some(hid) = tip.head_layer_id {
                    root_layer_ids.insert(hid);
                }
            }
            for m in provider.list_mounts(&rv, false)? {
                if let Some(bytes) = provider.get_view_head_by_id(&rv, &m.base_head_id)? {
                    let head = ViewHead::decrypt_from_bytes(&self.master_key, &rv, &bytes)?;
                    if let Some(hid) = head.head_layer_id {
                        root_layer_ids.insert(hid);
                    }
                } else {
                    root_layer_ids.insert(m.base_head_id);
                }
            }
        }

        let mut live_ids: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = root_layer_ids.into_iter().collect();
        let mut visited: HashSet<String> = HashSet::new();
        let layers_dir = self.vault_dir.join("layers");
        while let Some(lid) = queue.pop() {
            if !visited.insert(lid.clone()) {
                continue;
            }
            live_ids.insert(lid.clone());
            let local_idx = layers_dir.join(format!("{lid}.idx.enc"));
            let idx = if local_idx.is_file() {
                tarfs_tar::load_layer_index(&self.vault_dir, &self.master_key, &lid)?
            } else if let Some(bytes) = provider.get_layer_idx(&lid)? {
                tarfs_tar::open_index(&self.master_key, &lid, &bytes)?
            } else {
                return Err(anyhow!(
                    "Aborting remote layer GC: reachable layer index '{lid}' is missing"
                ));
            };
            for entry in &idx.entries {
                if !entry.blob_layer_id.is_empty() {
                    live_ids.insert(entry.blob_layer_id.clone());
                }
            }
            for p in idx.parents {
                if !visited.contains(&p) {
                    queue.push(p);
                }
            }
        }

        let mut deleted = 0usize;
        let mut deleted_any_local = false;
        for remote_lid in remote_layers {
            if live_ids.contains(&remote_lid) || self.tar_reader.has_open_handles(&remote_lid) {
                continue;
            }
            if provider.delete_layer(&remote_lid)? {
                deleted += 1;
            }
            for ext in ["tar", "idx.enc"] {
                let p = layers_dir.join(format!("{remote_lid}.{ext}"));
                if p.exists() && std::fs::remove_file(&p).is_ok() {
                    deleted_any_local = true;
                }
            }
        }
        if deleted_any_local {
            self.tar_reader.clear_tar_pool();
        }
        Ok(deleted)
    }

    /// Compact a view's ancestor `.tar` layers into a single base `.tar` layer without decrypting/re-encrypting unchanged files.
    pub fn compact_view(&self, view_name: &str) -> Result<String> {
        self.compact_view_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `compact_view`.
    pub fn compact_view_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<String> {
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(5, "Checking view sync status");
        }
        self.ensure_view_in_sync(view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(15, "Loading view DAG");
        }
        let view = self.open_view(view_name)?;
        if view.dirty_count() > 0 {
            return Err(anyhow!(
                "Cannot compact view '{view_name}' while it has uncommitted CoW files"
            ));
        }
        let Some(head_id) = view.head_layer_id() else {
            return Err(anyhow!("View '{view_name}' has no layers to compact"));
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;

        let ancestors = dag.topological_order(&head_id)?;
        let ancestor_set: std::collections::HashSet<String> = ancestors.iter().cloned().collect();

        for other_head in self.list_views()? {
            if other_head.view_name == view_name {
                continue;
            }
            if let Some(ref other_hid) = other_head.head_layer_id {
                let other_dag = LayerDag::load_reachable_with_cache(
                    &self.vault_dir,
                    &self.master_key,
                    &[other_hid.clone()],
                    self.layer_cache().map(|c| c.as_ref()),
                )?;
                for layer in other_dag.topological_order(other_hid)? {
                    if ancestor_set.contains(&layer) {
                        return Err(anyhow!(
                            "Cannot compact view '{view_name}': live view '{}' shares ancestry (layer {layer}) with this view. Compaction is rejected while live clones share ancestry.",
                            other_head.view_name
                        ));
                    }
                }
            }
        }

        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(30, "Building compacted layer");
        }
        let tree = dag.materialize_tree(Some(&head_id))?;
        let live: Vec<LayerEntry> = tree.into_values().collect();

        let now_dt = Utc::now();
        let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
        let new_layer_id = format!("compact_{}_{}", now_dt.format("%Y%m%d%H%M%S"), short_uuid);

        compact_layers_zero_reencrypt(
            &self.vault_dir,
            &self.master_key,
            &new_layer_id,
            view_name,
            &now_dt.to_rfc3339(),
            live,
        )?;

        let prev_gen = ViewHead::load(&self.vault_dir, view_name, &self.master_key)
            .map(|h| h.generation)
            .unwrap_or(0);
        let new_head = ViewHead {
            view_name: view_name.to_string(),
            head_layer_id: Some(new_layer_id.clone()),
            parent_heads: vec![head_id],
            generation: prev_gen.saturating_add(1),
            updated_at: now_dt.to_rfc3339(),
        };

        if let Some(p) = progress {
            p.report(45, "Publishing compacted view");
        }
        self.commit_and_prune_compacted_view_with_progress(
            view_name,
            &new_head,
            std::slice::from_ref(&new_layer_id),
            &ancestors,
            progress,
        )?;
        if let Some(p) = progress {
            p.report(100, "Compaction complete");
        }

        Ok(new_layer_id)
    }
}
