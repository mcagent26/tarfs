//! Durable pending-publication record that makes "remote head CAS, then local commit"
//! recoverable and idempotent.
//!
//! Protocol for a view-head snapshot with a remote provider:
//! 1. The immutable layer is durable on the provider and its index is saved locally.
//! 2. A `PendingPublication` is persisted (atomic write) BEFORE the remote compare-and-swap.
//! 3. The remote CAS runs. `Diverged` clears the record; an `Err` (unknown outcome) keeps it.
//! 4. After `Committed`, local head/composite/WAL are finalized and the record is removed LAST.
//!
//! If the process stops or local persistence fails after step 3, the next open/snapshot reads
//! the record, asks the provider for the current tip, and either finishes the local commit
//! (remote tip == recorded layer) or discards the record (the CAS never landed).

use tarfs_crypto::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use serde::{ Deserialize, Serialize };
use std::path::PathBuf;
use tarfs_tar::{ fsutil::atomic_write, LayerDag, ViewHead };

use crate::provider::safe_remove_file;
use crate::types::{ DirtyEntry, SnapshotReport };
use crate::view::{ TarFsView, ViewInner };

/// Persisted intent to advance a view head remotely; see module docs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPublication {
    /// Head the remote CAS expects (the local head when the snapshot started).
    pub expected_parent: Option<String>,
    /// Report for the snapshot being published (its `layer_id` is the candidate tip).
    pub report: SnapshotReport,
}

impl TarFsView {
    fn pending_path(&self) -> PathBuf {
        self.cache_dir.join("pending_publish.json")
    }

    pub(crate) fn write_pending(&self, pending: &PendingPublication) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(pending)?;
        atomic_write(&self.pending_path(), &bytes)
    }

    pub(crate) fn clear_pending(&self) -> Result<()> {
        safe_remove_file(&self.pending_path())
    }

    fn load_pending(&self) -> Result<Option<PendingPublication>> {
        let path = self.pending_path();
        match std::fs::read(&path) {
            Ok(raw) => {
                let p = serde_json::from_slice(&raw)
                    .with_context(|| format!("Corrupt pending publication record {:?}", path))?;
                Ok(Some(p))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow::Error::new(e)
                .context(format!("Failed to read pending publication record {:?}", path))),
        }
    }

    /// Commit a snapshot locally after its head was durably published remotely (or when no
    /// remote is configured): save head, advance in-memory head, rebuild composite, clear the
    /// WAL, remove staged upper files, and finally drop the pending record.
    pub(crate) fn finish_committed_snapshot(
        &self,
        guard: &mut ViewInner,
        candidate_head: ViewHead,
    ) -> Result<(f64, f64)> {
        let t_merge_start = std::time::Instant::now();
        let layer_id = candidate_head
            .head_layer_id
            .clone()
            .ok_or_else(|| anyhow!("Candidate head has no layer id"))?;
        let staged_files: Vec<String> = guard
            .wal
            .dirty
            .values()
            .filter_map(|d| match d {
                DirtyEntry::StagedFile { staging_file_name, .. } => Some(staging_file_name.clone()),
                _ => None,
            })
            .collect();

        candidate_head.save(&self.vault_dir, &self.master_key)?;
        guard.head = candidate_head;
        if let Some(c) = self.layer_cache() {
            let _ = c.cache_view_head(&self.master_key, &guard.head);
        }

        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[layer_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;
        let tree = dag.materialize_tree(Some(&layer_id))?;
        guard.composite.rebuild_from_tree(&tree)?;
        let index_merge_ms = t_merge_start.elapsed().as_secs_f64() * 1000.0;

        let t_publish_start = std::time::Instant::now();
        guard.wal.dirty.clear();
        guard.wal.pending_merge_parent = None;
        guard.wal.pending_merge_source_view = None;
        guard.wal.conflicts.clear();
        self.save_wal(&guard.wal)?;

        for fname in staged_files {
            let _ = std::fs::remove_file(self.upper_file_path(&fname));
        }
        self.clear_attr_cache();
        self.clear_pending()?;
        let publish_ms = t_publish_start.elapsed().as_secs_f64() * 1000.0;
        Ok((index_merge_ms, publish_ms))
    }

    /// Reconcile an interrupted publication (see module docs). Returns the recovered snapshot
    /// report when the remote head had advanced and the local commit was completed now.
    pub(crate) fn recover_pending_with_guard(
        &self,
        guard: &mut ViewInner,
    ) -> Result<Option<SnapshotReport>> {
        let Some(pending) = self.load_pending()? else {
            return Ok(None);
        };
        let Some(provider) = self.remote_provider() else {
            // Cannot decide without the provider; keep the record for a later attempt.
            return Ok(None);
        };
        let layer_id = pending.report.layer_id.clone();

        if guard.head.head_layer_id.as_deref() == Some(layer_id.as_str()) {
            // Local commit already finished; only the record removal was interrupted.
            self.clear_pending()?;
            return Ok(None);
        }

        // Check if the immutable head was durably written to the remote provider.
        let head_bytes_opt = provider.get_view_head_by_id(&self.view_name, &layer_id)?;
        let Some(head_bytes) = head_bytes_opt else {
            // The head publication never landed; clear pending record so retry can succeed safely.
            self.clear_pending()?;
            return Ok(None);
        };

        // Authenticate and decrypt the fetched head to ensure it matches the candidate snapshot
        let fetched_head = ViewHead::decrypt_from_bytes(&self.master_key, &self.view_name, &head_bytes)
            .with_context(|| format!("Failed to authenticate published view head for '{layer_id}'"))?;

        if fetched_head.head_layer_id.as_deref() != Some(layer_id.as_str())
            || fetched_head.parent_heads != pending.report.parents
            || fetched_head.updated_at != pending.report.created_at
        {
            return Err(anyhow!(
                "Published remote head for '{}' does not match pending candidate (declared layer_id={:?}, parents={:?}, updated_at={})",
                layer_id,
                fetched_head.head_layer_id,
                fetched_head.parent_heads,
                fetched_head.updated_at
            ));
        }

        if guard.head.head_layer_id != pending.expected_parent {
            // Local head moved independently since publication; do not rewind or overwrite it.
            self.clear_pending()?;
            return Ok(None);
        }

        self.finish_committed_snapshot(guard, fetched_head)?;
        Ok(Some(pending.report))
    }

    /// Reconcile an interrupted remote head publication for this view (used on open).
    /// Returns `true` if a pending local commit was completed.
    pub fn recover_pending_publication(&self) -> Result<bool> {
        let mut guard = self.inner.lock_checked()?;
        Ok(self.recover_pending_with_guard(&mut guard)?.is_some())
    }
}
