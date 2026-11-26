//! Directed Acyclic Graph (`LayerDag`) loading, deterministic topological order, Lowest Common
//! Ancestor (`LCA`) discovery, and flattening into an effective path tree.

use anyhow::{ anyhow, Context, Result };
use std::collections::{ HashMap, HashSet, VecDeque };
use std::path::Path;
use tarfs_crypto::MasterKey;

use crate::cache::LayerCache;
use crate::index::load_layer_index_with_recovery;
use crate::types::{ EntryKind, LayerEntry, LayerIndex };

#[derive(Debug)]
pub struct LayerDag {
    pub layers: HashMap<String, LayerIndex>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Visit {
    InProgress,
    Done,
}

impl LayerDag {
    /// Load all layers reachable from `roots`. Fails if any ancestor is missing, corrupt, or
    /// if the parent graph contains a cycle.
    pub fn load_reachable(
        vault_dir: &Path,
        master_key: &MasterKey,
        roots: &[String],
    ) -> Result<Self> {
        Self::load_reachable_with_cache(vault_dir, master_key, roots, None)
    }

    /// Load all layers reachable from `roots`, populating or falling back to `cache` if provided.
    /// When `vault_dir` is unreachable (e.g. offline mount), loads verified layer indexes from `cache`.
    pub fn load_reachable_with_cache(
        vault_dir: &Path,
        master_key: &MasterKey,
        roots: &[String],
        cache: Option<&LayerCache>,
    ) -> Result<Self> {
        let mut layers: HashMap<String, LayerIndex> = HashMap::new();
        let mut stack: Vec<(String, Option<String>)> =
            roots.iter().map(|r| (r.clone(), None)).collect();

        while let Some((id, referenced_by)) = stack.pop() {
            if layers.contains_key(&id) {
                continue;
            }
            let idx = match load_layer_index_with_recovery(vault_dir, master_key, &id) {
                Ok(remote_idx) => {
                    if let Some(c) = cache {
                        let _ = c.cache_layer_index(master_key, &remote_idx);
                    }
                    remote_idx
                }
                Err(remote_err) => {
                    if let Some(c) = cache {
                        match c.load_cached_index(master_key, &id)? {
                            Some(cached_idx) => cached_idx,
                            None => {
                                return Err(remote_err).with_context(|| match &referenced_by {
                                    Some(child) => format!("Missing or unreadable parent layer {id:?} of layer {child:?}"),
                                    None => format!("Missing or unreadable layer {id:?}"),
                                });
                            }
                        }
                    } else {
                        return Err(remote_err).with_context(|| match &referenced_by {
                            Some(child) => format!("Missing or unreadable parent layer {id:?} of layer {child:?}"),
                            None => format!("Missing or unreadable layer {id:?}"),
                        });
                    }
                }
            };
            for p in &idx.parents {
                if !layers.contains_key(p) {
                    stack.push((p.clone(), Some(id.clone())));
                }
            }
            layers.insert(id, idx);
        }

        let dag = Self { layers };
        for r in roots {
            dag.topological_order(r)?; // rejects cycles
        }
        Ok(dag)
    }

    /// Layers in topological order: every layer after all of its ancestors, `head_id` last.
    /// Deterministic: parents are visited in their recorded order (first parent's history first),
    /// so for merge layers later parents' unique history is applied after earlier parents'.
    /// Errors on unknown layers, missing parents and cycles. Iterative (no recursion depth limit).
    pub fn topological_order(&self, head_id: &str) -> Result<Vec<String>> {
        if !self.layers.contains_key(head_id) {
            return Err(anyhow!("Unknown layer {head_id:?}"));
        }
        let mut state: HashMap<&str, Visit> = HashMap::new();
        let mut order = Vec::new();
        let mut stack: Vec<(&str, usize)> = vec![(head_id, 0)];
        state.insert(head_id, Visit::InProgress);

        while let Some(&(id, next)) = stack.last() {
            let layer = &self.layers[id];
            if let Some(parent) = layer.parents.get(next) {
                stack.last_mut().unwrap().1 += 1;
                match state.get(parent.as_str()) {
                    Some(Visit::Done) => {}
                    Some(Visit::InProgress) => {
                        return Err(anyhow!("Layer DAG cycle detected at {parent:?} (via {id:?})"));
                    }
                    None => {
                        if !self.layers.contains_key(parent) {
                            return Err(anyhow!("Layer {id:?} references missing parent {parent:?}"));
                        }
                        state.insert(parent.as_str(), Visit::InProgress);
                        stack.push((parent.as_str(), 0));
                    }
                }
            } else {
                order.push(id.to_string());
                state.insert(id, Visit::Done);
                stack.pop();
            }
        }
        Ok(order)
    }

    fn ancestor_distances(&self, start: &str) -> HashMap<String, usize> {
        let mut dist = HashMap::new();
        let mut queue = VecDeque::new();
        dist.insert(start.to_string(), 0usize);
        queue.push_back(start.to_string());
        while let Some(curr) = queue.pop_front() {
            let d = dist[&curr];
            if let Some(layer) = self.layers.get(&curr) {
                for p in &layer.parents {
                    if !dist.contains_key(p) {
                        dist.insert(p.clone(), d + 1);
                        queue.push_back(p.clone());
                    }
                }
            }
        }
        dist
    }

    /// Find the Lowest Common Ancestor between two heads (a head is its own ancestor).
    ///
    /// Among all common ancestors, only true lowest common ancestors (those with no other
    /// common ancestor descending from them) are retained. If multiple lowest common ancestors
    /// exist (e.g. criss-cross merges), the one minimizing `dist_a + dist_b` is selected,
    /// with exact ties resolved by lexicographically smallest layer ID.
    /// Returns `None` for unrelated histories, a missing head, or an unknown layer.
    pub fn find_lca(&self, head_a: Option<&str>, head_b: Option<&str>) -> Option<String> {
        let (a, b) = (head_a?, head_b?);
        if !self.layers.contains_key(a) || !self.layers.contains_key(b) {
            return None;
        }
        let dist_a = self.ancestor_distances(a);
        let dist_b = self.ancestor_distances(b);
        let common: HashSet<&String> = dist_a
            .keys()
            .filter(|id| dist_b.contains_key(*id))
            .collect();
        if common.is_empty() {
            return None;
        }

        // A common ancestor is redundant if it is a proper ancestor of another common ancestor.
        let mut redundant = HashSet::new();
        for &c in &common {
            if let Some(layer) = self.layers.get(c) {
                let mut stack = layer.parents.clone();
                let mut visited = HashSet::new();
                while let Some(p) = stack.pop() {
                    if visited.insert(p.clone()) {
                        if common.contains(&p) {
                            redundant.insert(p.clone());
                        }
                        if let Some(parent_layer) = self.layers.get(&p) {
                            stack.extend(parent_layer.parents.iter().cloned());
                        }
                    }
                }
            }
        }

        let mut candidates: Vec<(usize, &String)> = common
            .into_iter()
            .filter(|id| !redundant.contains(*id))
            .map(|id| (dist_a[id] + dist_b[id], id))
            .collect();

        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        candidates.first().map(|(_, id)| (*id).clone())
    }

    /// Materialize the effective `path -> LayerEntry` map at `head_id`, applying layers in
    /// topological order and each layer's entries in recorded order. A whiteout removes the
    /// path and its whole subtree; a later entry for the same path overwrites earlier ones.
    ///
    /// Merge layers (two parents) must record an explicit entry (or whiteout) for every path
    /// whose resolution differs from "later parent wins" — see current merge snapshots.
    pub fn materialize_tree(&self, head_id: Option<&str>) -> Result<HashMap<String, LayerEntry>> {
        let mut tree = HashMap::new();
        let Some(head) = head_id else {
            return Ok(tree);
        };
        let mut seen = HashSet::new();
        for layer_id in self.topological_order(head)? {
            if !seen.insert(layer_id.clone()) {
                continue;
            }
            for entry in &self.layers[&layer_id].entries {
                if entry.kind == EntryKind::Whiteout {
                    tree.remove(&entry.path);
                    let prefix = format!("{}/", entry.path);
                    tree.retain(|k: &String, _| !k.starts_with(&prefix));
                } else {
                    tree.insert(entry.path.clone(), entry.clone());
                }
            }
        }
        Ok(tree)
    }
}
