//! Layer listing and summary queries for a view.

use super::*;

impl VaultManager {
    /// List all layers reachable from `view_name` using local vault/cache metadata only.
    pub fn list_layers_for_view_local(&self, view_name: &str) -> Result<Vec<LayerIndex>> {
        let view = self.open_view(view_name)?;
        let Some(head_id) = view.head_layer_id() else {
            return Ok(Vec::new());
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;
        let mut out = Vec::new();
        for lid in dag.topological_order(&head_id)? {
            if let Some(idx) = dag.layers.get(&lid) {
                out.push(idx.clone());
            }
        }
        Ok(out)
    }

    pub fn list_layers_for_view(&self, view_name: &str) -> Result<Vec<LayerIndex>> {
        self.ensure_view_in_sync(view_name)?;
        self.list_layers_for_view_local(view_name)
    }

    pub(super) fn layer_tar_file_size(&self, layer_id: &str) -> Option<u64> {
        let local_path = self.vault_dir.join("layers").join(format!("{layer_id}.tar"));
        if let Ok(meta) = std::fs::metadata(&local_path) {
            return Some(meta.len());
        }
        if let Some(cache) = self.layer_cache() {
            let cached_path = cache.layer_tar_path(layer_id);
            if let Ok(meta) = std::fs::metadata(&cached_path) {
                return Some(meta.len());
            }
        }
        None
    }

    /// List reachable layers for `view_name`, annotated with view head pointers and `.tar` file sizes.
    pub fn list_layers_for_view_summary(&self, view_name: &str) -> Result<Vec<VaultLayerSummary>> {
        self.ensure_view_in_sync(view_name)?;
        let view = self.open_view(view_name)?;
        let Some(head_id) = view.head_layer_id() else {
            return Ok(Vec::new());
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;
        let views = self.list_views()?;
        let mut head_map: HashMap<String, Vec<String>> = HashMap::new();
        for vh in views {
            if let Some(hid) = vh.head_layer_id {
                head_map.entry(hid).or_default().push(vh.view_name);
            }
        }
        for vlist in head_map.values_mut() {
            vlist.sort();
        }
        let mut out = Vec::new();
        for lid in dag.topological_order(&head_id)? {
            if let Some(idx) = dag.layers.get(&lid) {
                let head_views = head_map.get(&idx.layer_id).cloned().unwrap_or_default();
                out.push(VaultLayerSummary {
                    layer_id: idx.layer_id.clone(),
                    parents: idx.parents.clone(),
                    view_name: idx.view_name.clone(),
                    head_views,
                    message: idx.message.clone(),
                    created_at: idx.created_at.clone(),
                    entry_count: idx.entries.len(),
                    tar_size: self.layer_tar_file_size(&idx.layer_id),
                });
            }
        }
        out.reverse();
        Ok(out)
    }
}
