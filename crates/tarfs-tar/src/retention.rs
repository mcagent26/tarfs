//! Layer retention planning: which layers must be kept because a view head still needs them.
//! Planning only; nothing is deleted here.

use anyhow::{ anyhow, Result };
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use tarfs_crypto::MasterKey;

use crate::dag::LayerDag;
use crate::types::{ EntryKind, ViewHead };
use crate::validate::validate_id;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    /// Layers that must stay: ancestors of any head plus layers whose blobs are still referenced.
    pub retained: BTreeSet<String>,
    /// Layers present on disk that nothing references any more.
    pub unreferenced: BTreeSet<String>,
}

/// IDs of all layers present in `layers/` (by `.tar` or `.idx.enc`); hidden temp files are ignored.
pub fn list_layer_ids(vault_dir: &Path) -> Result<BTreeSet<String>> {
    let dir = vault_dir.join("layers");
    let mut ids = BTreeSet::new();
    if !dir.exists() {
        return Ok(ids);
    }
    for entry in fs::read_dir(&dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let id = name
            .strip_suffix(".idx.enc")
            .or_else(|| name.strip_suffix(".tar"));
        if let Some(id) = id {
            validate_id("layer id", id)?;
            ids.insert(id.to_string());
        }
    }
    Ok(ids)
}

/// Compute which layers are still referenced by all view heads plus `extra_heads`.
/// Retention follows parent edges **and** cross-layer blob references. Errors if a referenced
/// blob layer's `.tar` is missing, so a compaction/GC decision is never based on a broken vault.
pub fn plan_layer_retention(
    vault_dir: &Path,
    master_key: &MasterKey,
    extra_heads: &[String],
) -> Result<RetentionPlan> {
    let mut roots: Vec<String> = ViewHead::list_views(vault_dir, master_key)?
        .into_iter()
        .filter_map(|h| h.head_layer_id)
        .collect();
    for h in extra_heads {
        validate_id("extra head layer id", h)?;
    }
    roots.extend(extra_heads.iter().cloned());

    let dag = LayerDag::load_reachable(vault_dir, master_key, &roots)?;
    let mut retained: BTreeSet<String> = dag.layers.keys().cloned().collect();
    for layer in dag.layers.values() {
        for e in &layer.entries {
            if e.kind == EntryKind::File {
                let tar = vault_dir.join("layers").join(format!("{}.tar", e.blob_layer_id));
                if !tar.exists() {
                    return Err(anyhow!(
                        "Layer {:?} entry {:?} references missing blob layer {:?}",
                        layer.layer_id,
                        e.path,
                        e.blob_layer_id
                    ));
                }
                retained.insert(e.blob_layer_id.clone());
            }
        }
    }
    let unreferenced = list_layer_ids(vault_dir)?
        .difference(&retained)
        .cloned()
        .collect();
    Ok(RetentionPlan { retained, unreferenced })
}
