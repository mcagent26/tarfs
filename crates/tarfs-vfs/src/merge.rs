//! 3-Way DAG Merge Engine, Conflict Resolution, Incremental Snapshots, Verified Backups,
//! and Extended Attributes (`xattr`) / `.tarfs/ctl` actions on `TarFsView`.

use tarfs_crypto::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use chrono::Utc;
use std::collections::BTreeSet;
use std::fs;
use std::path::{ Path, PathBuf };
use tarfs_tar::{
    fsutil::create_dir_all_private,
    load_layer_index_with_recovery,
    normalize_rel_path,
    rebuild_index_from_tar,
    write_layer_tar,
    write_layer_tar_to_writer,
    EntryKind,
    LayerDag,
    NewLayerItem,
    ViewHead,
};
use uuid::Uuid;

use crate::pending::PendingPublication;
use crate::types::{
    BackupReport,
    ConflictKind,
    ConflictResolution,
    DirtyEntry,
    MergeConflict,
    MergeReport,
    SnapshotReport,
};
use crate::view::{ FrozenOverlay, TarFsView };

impl TarFsView {
    pub(crate) fn build_layer_items_from_dirty(
        &self,
        dirty_map: &std::collections::HashMap<String, DirtyEntry>,
        staging_dir: Option<&Path>,
    ) -> (Vec<NewLayerItem>, usize, usize) {
        let mut items = Vec::new();
        let mut files_committed = 0usize;
        let mut whiteouts_committed = 0usize;

        let mut dirty_keys: Vec<String> = dirty_map.keys().cloned().collect();
        dirty_keys.sort();

        for key in dirty_keys {
            let dirty = dirty_map.get(&key).unwrap();
            match dirty {
                DirtyEntry::StagedFile {
                    path,
                    staging_file_name,
                    mode,
                    uid,
                    gid,
                    mtime_sec,
                    xattrs,
                    ..
                } => {
                    files_committed += 1;
                    let source_path = match staging_dir {
                        Some(dir) => dir.join(staging_file_name),
                        None => self.upper_file_path(staging_file_name),
                    };
                    items.push(NewLayerItem::NewFile {
                        path: path.clone(),
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        source_path,
                        xattrs: xattrs.clone(),
                    });
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    files_committed += 1;
                    items.push(NewLayerItem::ExistingBlobFile {
                        entry: entry.clone(),
                    });
                }
                DirtyEntry::Directory {
                    path,
                    mode,
                    uid,
                    gid,
                    mtime_sec,
                    xattrs,
                } => {
                    items.push(NewLayerItem::Directory {
                        path: path.clone(),
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        xattrs: xattrs.clone(),
                    });
                }
                DirtyEntry::Symlink {
                    path,
                    target,
                    uid,
                    gid,
                    mtime_sec,
                } => {
                    files_committed += 1;
                    items.push(NewLayerItem::Symlink {
                        path: path.clone(),
                        target: target.clone(),
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                    });
                }
                DirtyEntry::Whiteout { path, mtime_sec } => {
                    whiteouts_committed += 1;
                    items.push(NewLayerItem::Whiteout {
                        path: path.clone(),
                        mtime_sec: *mtime_sec,
                    });
                }
            }
        }

        (items, files_committed, whiteouts_committed)
    }

    fn cleanup_staged_snapshot_artifacts(
        &self,
        layer_id: &str,
        remove_tar: bool,
        remove_remote: bool,
    ) -> Result<()> {
        let mut errors = Vec::new();
        let layers_dir = self.vault_dir.join("layers");
        let idx_path = layers_dir.join(format!("{layer_id}.idx.enc"));
        if let Err(e) = crate::provider::safe_remove_file(&idx_path) {
            errors.push(format!("{e:#}"));
        }
        if remove_tar {
            let tar_path = layers_dir.join(format!("{layer_id}.tar"));
            if let Err(e) = crate::provider::safe_remove_file(&tar_path) {
                errors.push(format!("{e:#}"));
            }
        }
        if remove_remote {
            if let Some(ref provider) = self.remote_provider() {
                if let Err(e) = provider.delete_layer(layer_id) {
                    errors.push(format!(
                        "Failed to delete unpublished remote layer '{layer_id}': {e:#}"
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }

    fn pack_upload_and_publish_head(
        &self,
        layer_id: &str,
        parents: Vec<String>,
        message: &str,
        created_at: &str,
        items: Vec<NewLayerItem>,
        expected_parent: Option<String>,
        report: &SnapshotReport,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<(ViewHead, f64, crate::provider::ProcessLock)> {
        if let Some(p) = progress {
            p.check_cancelled("Snapshot")?;
            p.report(25, "Packing and encrypting layer");
        }
        let t_pack_start = std::time::Instant::now();
        let mut remote_layer_committed = false;
        let new_index = if self.is_stream_mode() {
            let provider = self.remote_provider().ok_or_else(|| {
                anyhow!(
                    "Stream mode is active on view '{}' but no remote storage provider is configured",
                    self.view_name
                )
            })?;
            let mut staged_writer = provider.stage_layer_writer(layer_id)?;
            let build_res = write_layer_tar_to_writer(
                &mut staged_writer,
                &self.master_key,
                layer_id,
                parents.clone(),
                &self.view_name,
                message,
                created_at,
                items,
                &self.vault_dir,
                Some(provider.as_ref()),
            );
            let (index, idx_encrypted) = match build_res {
                Ok(pair) => pair,
                Err(e) => {
                    if let Err(abort_err) = staged_writer.abort() {
                        return Err(anyhow!("{e}; staged writer abort also failed: {abort_err}"));
                    }
                    return Err(e);
                }
            };
            if let Some(p) = progress {
                if let Err(e) = p.check_cancelled("Snapshot") {
                    if let Err(abort_err) = staged_writer.abort() {
                        return Err(anyhow!("{e}; staged writer abort also failed: {abort_err}"));
                    }
                    return Err(e);
                }
                p.report(55, "Committing streamed layer");
            }
            staged_writer.commit(&idx_encrypted)?;
            remote_layer_committed = true;
            if !provider.verify_remote_durability(layer_id)? {
                let err = anyhow!(
                    "Remote provider '{}' failed to confirm durable persistence of layer {}",
                    provider.provider_name(),
                    layer_id
                );
                if let Err(cleanup_err) = self.cleanup_staged_snapshot_artifacts(layer_id, false, true) {
                    return Err(err.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                }
                return Err(err);
            }

            let layers_dir = self.vault_dir.join("layers");
            create_dir_all_private(&layers_dir)?;
            let idx_path = layers_dir.join(format!("{layer_id}.idx.enc"));
            tarfs_tar::fsutil::atomic_write(&idx_path, &idx_encrypted)?;

            if provider.confirms_cloud_durability() {
                if let Some(ref cache) = self.layer_cache() {
                    cache.mark_remotely_durable(layer_id)?;
                }
            }
            index
        } else {
            let idx = write_layer_tar(
                &self.vault_dir,
                &self.master_key,
                layer_id,
                parents.clone(),
                &self.view_name,
                message,
                created_at,
                items,
            )?;

            let tar_path = self.vault_dir.join("layers").join(format!("{layer_id}.tar"));
            let idx_path = self.vault_dir.join("layers").join(format!("{layer_id}.idx.enc"));

            if let Some(p) = progress {
                if let Err(e) = p.check_cancelled("Snapshot") {
                    if let Err(cleanup_err) = self.cleanup_staged_snapshot_artifacts(layer_id, true, false) {
                        return Err(e.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                    }
                    return Err(e);
                }
            }

            if let Some(ref provider) = self.remote_provider() {
                if let Some(p) = progress {
                    p.report(40, "Uploading layer to remote provider");
                }
                let tp = progress.map(|p| p.transfer_progress(40, 80, "Uploading layer"));
                let upload_res = (|| -> Result<()> {
                    provider.upload_layer_file_with_progress(
                        layer_id,
                        &tar_path,
                        &idx_path,
                        tp.as_ref(),
                    )?;
                    remote_layer_committed = true;
                    if let Some(p) = progress {
                        p.check_cancelled("Snapshot")?;
                    }
                    if !provider.verify_remote_durability(layer_id)? {
                        return Err(anyhow!(
                            "Remote provider '{}' failed to confirm durable persistence of layer {}",
                            provider.provider_name(),
                            layer_id
                        ));
                    }
                    Ok(())
                })();
                if let Err(e) = upload_res {
                    if let Err(cleanup_err) =
                        self.cleanup_staged_snapshot_artifacts(layer_id, true, remote_layer_committed)
                    {
                        return Err(e.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                    }
                    return Err(e);
                }

                if provider.confirms_cloud_durability() {
                    if let Some(ref cache) = self.layer_cache() {
                        cache.mark_remotely_durable(layer_id)?;
                    }
                }
            }
            idx
        };
        let pack_encrypt_ms = t_pack_start.elapsed().as_secs_f64() * 1000.0;

        if let Some(p) = progress {
            if let Err(e) = p.check_cancelled("Snapshot") {
                if let Err(cleanup_err) = self.cleanup_staged_snapshot_artifacts(
                    layer_id,
                    !self.is_stream_mode(),
                    remote_layer_committed,
                ) {
                    return Err(e.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                }
                return Err(e);
            }
            p.report(85, "Publishing view head");
        }

        if let Some(c) = self.layer_cache() {
            let _ = c.cache_layer_index(&self.master_key, &new_index);
        }

        let head_lock = crate::provider::ProcessLock::acquire(
            &self.vault_dir.join("locks"),
            &format!("head-{}", self.view_name),
        )?;
        let head_file = self.vault_dir.join("heads").join(format!("{}.head.enc", self.view_name));
        let mut prev_generation = 0u64;
        match fs::symlink_metadata(&head_file) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(anyhow!(
                        "View head file {:?} is a symlink, which is not permitted",
                        head_file
                    ));
                }
                if meta.is_file() {
                    let current_disk_head = ViewHead::load(&self.vault_dir, &self.view_name, &self.master_key)?;
                    if current_disk_head.head_layer_id != expected_parent {
                        return Err(anyhow!(
                            "Concurrent head update conflict on view '{}': expected parent {:?}, but current on-disk head was advanced to {:?}",
                            self.view_name,
                            expected_parent,
                            current_disk_head.head_layer_id
                        ));
                    }
                    prev_generation = current_disk_head.generation;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if expected_parent.is_some() {
                    return Err(anyhow!(
                        "Concurrent head update conflict on view '{}': expected parent {:?}, but on-disk head file does not exist",
                        self.view_name,
                        expected_parent
                    ));
                }
            }
            Err(e) => {
                return Err(anyhow::Error::new(e)).with_context(|| {
                    format!("Failed to query filesystem metadata for {:?}", head_file)
                });
            }
        }

        let candidate_head = ViewHead {
            view_name: self.view_name.clone(),
            head_layer_id: Some(layer_id.to_string()),
            parent_heads: parents,
            generation: prev_generation.saturating_add(1),
            updated_at: created_at.to_string(),
        };

        if let Some(ref provider) = self.remote_provider() {
            let candidate_bytes = candidate_head.encrypt_to_bytes(&self.master_key)?;
            self.write_pending(&PendingPublication {
                expected_parent,
                report: report.clone(),
            })?;
            provider.publish_view_head(&self.view_name, layer_id, &candidate_bytes)?;
            let _ = crate::manager::prune_subsumed_heads_with_key(
                &self.master_key,
                &self.view_name,
                provider.as_ref(),
            );
        }

        Ok((candidate_head, pack_encrypt_ms, head_lock))
    }

    fn ensure_in_sync_for_snapshot(
        &self,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<()> {
        if let Some(p) = progress {
            p.check_cancelled("Snapshot")?;
            p.report(5, "Verifying view sync status");
        }
        let Some(provider) = self.remote_provider() else {
            return Ok(());
        };
        let (pending_merge_parent, local_head) = {
            let guard = self.inner.lock_checked()?;
            (
                guard.wal.pending_merge_parent.clone(),
                guard.head.head_layer_id.clone(),
            )
        };
        crate::manager::verify_view_in_sync_for_snapshot(
            &self.vault_dir,
            &self.master_key,
            &self.view_name,
            provider.as_ref(),
            pending_merge_parent.as_deref(),
        )?;
        if pending_merge_parent.is_some() {
            if let Some(ref lid) = local_head {
                let cache_opt = self.layer_cache();
                crate::manager::upload_missing_local_dag_layers_with_progress(
                    &self.vault_dir,
                    &self.master_key,
                    &self.view_name,
                    lid,
                    cache_opt.as_ref().map(|c| c.as_ref()),
                    provider.as_ref(),
                    progress,
                    10,
                    20,
                )?;
            }
        }
        Ok(())
    }

    /// Package all dirty CoW files, metadata updates, and whiteouts into a new incremental
    /// `<timestamp>_<uuid>.tar` + `.idx.enc` layer, update `heads/<view>.head.enc`, and clear `upper/`.
    pub fn snapshot(&self, message: &str, force: bool) -> Result<SnapshotReport> {
        self.snapshot_with_progress(message, force, None)
    }

    /// Progress- and cancellation-aware variant of `snapshot`.
    pub fn snapshot_with_progress(
        &self,
        message: &str,
        force: bool,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<SnapshotReport> {
        let t_total_start = std::time::Instant::now();
        self.ensure_in_sync_for_snapshot(progress)?;
        if let Some(p) = progress {
            p.check_cancelled("Snapshot")?;
            p.report(20, "Scanning CoW changes");
        }
        let mut guard = self.inner.lock_checked()?;

        if !guard.wal.conflicts.is_empty() && !force {
            return Err(anyhow!(
                "Cannot take snapshot on view '{}' while {} merge conflict(s) remain unresolved in .tarfs/merge/incoming/",
                self.view_name,
                guard.wal.conflicts.len()
            ));
        }

        if let Some(recovered) = self.recover_pending_with_guard(&mut guard)? {
            return Ok(recovered);
        }

        if !force && guard.wal.dirty.is_empty() && guard.wal.pending_merge_parent.is_none() {
            return Err(anyhow!(
                "No changes to snapshot on view '{}' (staging is clean; pass force to create an empty snapshot)",
                self.view_name
            ));
        }

        let now_dt = Utc::now();
        let created_at = now_dt.to_rfc3339();
        let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
        let layer_id = format!("{}_{}", now_dt.format("%Y%m%d%H%M%S"), short_uuid);

        let mut parents = Vec::new();
        if let Some(ref h) = guard.head.head_layer_id {
            parents.push(h.clone());
        }
        if let Some(ref merge_parent) = guard.wal.pending_merge_parent {
            if !parents.contains(merge_parent) {
                parents.push(merge_parent.clone());
            }
        }

        let t_scan_start = std::time::Instant::now();
        let (items, files_committed, whiteouts_committed) =
            self.build_layer_items_from_dirty(&guard.wal.dirty, None);
        let scan_ms = t_scan_start.elapsed().as_secs_f64() * 1000.0;

        let mut report = SnapshotReport {
            view_name: self.view_name.clone(),
            layer_id: layer_id.clone(),
            parents: parents.clone(),
            files_committed,
            whiteouts_committed,
            created_at: created_at.clone(),
            divergent_view: None,
            phase_timings: None,
        };

        let expected_parent = guard.head.head_layer_id.clone();
        let (candidate_head, pack_encrypt_ms, _head_lock) = self.pack_upload_and_publish_head(
            &layer_id,
            parents,
            message,
            &created_at,
            items,
            expected_parent,
            &report,
            progress,
        )?;

        if let Some(p) = progress {
            p.report(92, "Finalizing local view state");
        }
        let (index_merge_ms, publish_ms) = self.finish_committed_snapshot(&mut guard, candidate_head)?;
        let total_ms = t_total_start.elapsed().as_secs_f64() * 1000.0;
        report.phase_timings = Some(crate::types::SnapshotPhaseTimings {
            scan_ms,
            pack_encrypt_ms,
            index_merge_ms,
            publish_ms,
            total_ms,
        });
        if let Some(p) = progress {
            p.report(100, "Snapshot complete");
        }
        Ok(report)
    }

    /// Non-blocking background WAN snapshot using `upper_gen2` CoW overlay rotation:
    /// 1. Drains open writable `VfsFileHandle`s.
    /// 2. Freezes current `upper_gen1` dirty state into `upper_frozen/<layer_id>/` and rotates
    ///    active foreground writes to a fresh `upper_gen2` overlay, releasing `self.inner`.
    /// 3. Streams/uploads `upper_gen1` and publishes head without holding `self.inner`.
    /// 4. Retires `upper_gen1` on success, or restores un-overwritten `upper_gen1` entries on failure.
    pub fn snapshot_nonblocking(
        &self,
        message: &str,
        force: bool,
        drain_timeout: std::time::Duration,
    ) -> Result<SnapshotReport> {
        self.snapshot_nonblocking_with_progress(message, force, drain_timeout, None)
    }

    /// Progress- and cancellation-aware variant of `snapshot_nonblocking`.
    pub fn snapshot_nonblocking_with_progress(
        &self,
        message: &str,
        force: bool,
        drain_timeout: std::time::Duration,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<SnapshotReport> {
        let t_total_start = std::time::Instant::now();
        self.ensure_in_sync_for_snapshot(progress)?;
        if let Some(p) = progress {
            p.check_cancelled("Snapshot")?;
            p.report(18, "Draining writable file handles");
        }
        self.wait_writable_handles_drained(drain_timeout)?;
        if let Some(p) = progress {
            p.check_cancelled("Snapshot")?;
            p.report(22, "Freezing CoW overlay");
        }

        let (
            layer_id,
            created_at,
            parents,
            expected_parent,
            frozen_dirty,
            frozen_dir,
            frozen_merge_parent,
            frozen_merge_source,
            scan_ms,
            mut report,
        ) = {
            let mut guard = self.inner.lock_checked()?;

            if guard.frozen_overlay.is_some() {
                return Err(anyhow!(
                    "Another non-blocking snapshot is already in flight on view '{}'",
                    self.view_name
                ));
            }
            if !guard.wal.conflicts.is_empty() && !force {
                return Err(anyhow!(
                    "Cannot take snapshot on view '{}' while {} merge conflict(s) remain unresolved",
                    self.view_name,
                    guard.wal.conflicts.len()
                ));
            }
            if let Some(recovered) = self.recover_pending_with_guard(&mut guard)? {
                return Ok(recovered);
            }
            if !force && guard.wal.dirty.is_empty() && guard.wal.pending_merge_parent.is_none() {
                return Err(anyhow!(
                    "No changes to snapshot on view '{}' (staging is clean; pass force to create an empty snapshot)",
                    self.view_name
                ));
            }

            let now_dt = Utc::now();
            let created_at = now_dt.to_rfc3339();
            let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
            let layer_id = format!("{}_{}", now_dt.format("%Y%m%d%H%M%S"), short_uuid);

            let mut parents = Vec::new();
            if let Some(ref h) = guard.head.head_layer_id {
                parents.push(h.clone());
            }
            if let Some(ref merge_parent) = guard.wal.pending_merge_parent {
                if !parents.contains(merge_parent) {
                    parents.push(merge_parent.clone());
                }
            }

            let t_scan_start = std::time::Instant::now();
            let frozen_dir = self.cache_dir.join("upper_frozen").join(&layer_id);
            create_dir_all_private(&frozen_dir)?;

            let frozen_dirty = std::mem::take(&mut guard.wal.dirty);
            let frozen_merge_parent = guard.wal.pending_merge_parent.take();
            let frozen_merge_source = guard.wal.pending_merge_source_view.take();

            for entry in frozen_dirty.values() {
                if let DirtyEntry::StagedFile { staging_file_name, .. } = entry {
                    let src = self.upper_file_path(staging_file_name);
                    let dst = frozen_dir.join(staging_file_name);
                    if src.exists() {
                        fs::rename(&src, &dst)?;
                    }
                }
            }

            guard.frozen_overlay = Some(FrozenOverlay {
                dirty: frozen_dirty.clone(),
                frozen_dir: frozen_dir.clone(),
            });
            guard.wal.frozen_overlay = Some(crate::types::FrozenOverlayWal {
                layer_id: layer_id.clone(),
                dirty: frozen_dirty.clone(),
                pending_merge_parent: frozen_merge_parent.clone(),
                pending_merge_source_view: frozen_merge_source.clone(),
            });
            self.save_wal(&guard.wal)?;

            let (_, files_committed, whiteouts_committed) =
                self.build_layer_items_from_dirty(&frozen_dirty, Some(&frozen_dir));
            let scan_ms = t_scan_start.elapsed().as_secs_f64() * 1000.0;

            let report = SnapshotReport {
                view_name: self.view_name.clone(),
                layer_id: layer_id.clone(),
                parents: parents.clone(),
                files_committed,
                whiteouts_committed,
                created_at: created_at.clone(),
                divergent_view: None,
                phase_timings: None,
            };
            let expected_parent = guard.head.head_layer_id.clone();

            (
                layer_id,
                created_at,
                parents,
                expected_parent,
                frozen_dirty,
                frozen_dir,
                frozen_merge_parent,
                frozen_merge_source,
                scan_ms,
                report,
            )
        };

        // Lock released: foreground writes now proceed against upper_gen2!
        let (items, _, _) = self.build_layer_items_from_dirty(&frozen_dirty, Some(&frozen_dir));
        let upload_res = self.pack_upload_and_publish_head(
            &layer_id,
            parents,
            message,
            &created_at,
            items,
            expected_parent,
            &report,
            progress,
        );

        match upload_res {
            Ok((candidate_head, pack_encrypt_ms, _head_lock)) => {
                if let Some(p) = progress {
                    p.report(92, "Finalizing local view state");
                }
                let mut guard = self.inner.lock_checked()?;
                let t_merge_start = std::time::Instant::now();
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
                guard.frozen_overlay = None;
                guard.wal.frozen_overlay = None;
                self.save_wal(&guard.wal)?;
                let _ = fs::remove_dir_all(&frozen_dir);
                self.clear_attr_cache();
                self.clear_pending()?;
                let publish_ms = t_publish_start.elapsed().as_secs_f64() * 1000.0;

                let total_ms = t_total_start.elapsed().as_secs_f64() * 1000.0;
                report.phase_timings = Some(crate::types::SnapshotPhaseTimings {
                    scan_ms,
                    pack_encrypt_ms,
                    index_merge_ms,
                    publish_ms,
                    total_ms,
                });
                if let Some(p) = progress {
                    p.report(100, "Snapshot complete");
                }
                Ok(report)
            }
            Err(e) => {
                // Upload or head publication failed: preserve un-overwritten upper_gen1 entries for retry!
                let mut guard = self.inner.lock_checked()?;
                guard.wal.frozen_overlay = None;
                if let Some(frozen) = guard.frozen_overlay.take() {
                    for (k, entry) in frozen.dirty {
                        if !guard.wal.dirty.contains_key(&k) {
                            if let DirtyEntry::StagedFile { ref staging_file_name, .. } = entry {
                                let src = frozen.frozen_dir.join(staging_file_name);
                                let dst = self.upper_file_path(staging_file_name);
                                if src.exists() {
                                    let _ = fs::rename(&src, &dst);
                                }
                            }
                            guard.wal.dirty.insert(k, entry);
                        }
                    }
                    if guard.wal.pending_merge_parent.is_none() {
                        guard.wal.pending_merge_parent = frozen_merge_parent;
                        guard.wal.pending_merge_source_view = frozen_merge_source;
                    }
                    let _ = self.save_wal(&guard.wal);
                    let _ = fs::remove_dir_all(&frozen.frozen_dir);
                }
                Err(e)
            }
        }
    }

    /// Perform a 3-way merge from `source_view_name` into `self` (`target_view`).
    pub fn merge_from(&self, source_view_name: &str) -> Result<MergeReport> {
        let source_head = ViewHead::load(&self.vault_dir, source_view_name, &self.master_key)
            .with_context(|| format!("Source view '{source_view_name}' not found"))?;
        let Some(src_head_id) = source_head.head_layer_id else {
            return Err(anyhow!(
                "Source view '{source_view_name}' has no committed snapshots to merge"
            ));
        };
        self.merge_from_head(&src_head_id, Some(source_view_name))
    }

    /// Perform a 3-way merge into `self` directly from an incoming head layer ID.
    pub fn merge_from_head(&self, src_head_id: &str, source_view_label: Option<&str>) -> Result<MergeReport> {
        let view_label = source_view_label.unwrap_or(src_head_id);
        let mut guard = self.inner.lock_checked()?;
        if !guard.wal.dirty.is_empty() {
            return Err(anyhow!(
                "Target view '{}' has uncommitted CoW changes. Please take a snapshot before merging.",
                self.view_name
            ));
        }

        let mut roots = vec![src_head_id.to_string()];
        if let Some(ref local_head_id) = guard.head.head_layer_id {
            roots.push(local_head_id.clone());
        }

        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &roots,
            self.layer_cache().map(|c| c.as_ref()),
        )?;
        let lca_id = dag.find_lca(guard.head.head_layer_id.as_deref(), Some(src_head_id));

        let base_tree = dag.materialize_tree(lca_id.as_deref())?;
        let local_tree = dag.materialize_tree(guard.head.head_layer_id.as_deref())?;
        let incoming_tree = dag.materialize_tree(Some(src_head_id))?;

        let mut all_paths = BTreeSet::new();
        for k in base_tree.keys() {
            all_paths.insert(k.clone());
        }
        for k in local_tree.keys() {
            all_paths.insert(k.clone());
        }
        for k in incoming_tree.keys() {
            all_paths.insert(k.clone());
        }

        let mut auto_merged_paths = Vec::new();
        let mut conflict_paths = Vec::new();
        let now = Utc::now().timestamp();

        for path in all_paths {
            let b = base_tree.get(&path);
            let l = local_tree.get(&path);
            let i = incoming_tree.get(&path);

            if matches!(l.map(|e| e.kind), Some(EntryKind::Directory))
                && matches!(i.map(|e| e.kind), Some(EntryKind::Directory))
            {
                continue;
            }

            let b_hash = b.map(|e| e.blake3_hex.as_str());
            let l_hash = l.map(|e| e.blake3_hex.as_str());
            let i_hash = i.map(|e| e.blake3_hex.as_str());

            match (b_hash, l_hash, i_hash) {
                (_, lh, ih) if lh == ih => {
                    if let (Some(b_entry), Some(l_entry), Some(i_entry)) = (b, l, i) {
                        let l_mode_changed = l_entry.mode != b_entry.mode;
                        let i_mode_changed = i_entry.mode != b_entry.mode;
                        let l_uid_changed = l_entry.uid != b_entry.uid;
                        let i_uid_changed = i_entry.uid != b_entry.uid;
                        let l_gid_changed = l_entry.gid != b_entry.gid;
                        let i_gid_changed = i_entry.gid != b_entry.gid;
                        let l_xattrs_changed = l_entry.xattrs != b_entry.xattrs;
                        let i_xattrs_changed = i_entry.xattrs != b_entry.xattrs;

                        let mode_conflict = l_mode_changed && i_mode_changed && l_entry.mode != i_entry.mode;
                        let uid_conflict = l_uid_changed && i_uid_changed && l_entry.uid != i_entry.uid;
                        let gid_conflict = l_gid_changed && i_gid_changed && l_entry.gid != i_entry.gid;
                        let xattrs_conflict = l_xattrs_changed && i_xattrs_changed && l_entry.xattrs != i_entry.xattrs;

                        if mode_conflict || uid_conflict || gid_conflict || xattrs_conflict {
                            conflict_paths.push(path.clone());
                            guard.wal.conflicts.insert(
                                path.clone(),
                                MergeConflict {
                                    path,
                                    kind: ConflictKind::ModifyModify,
                                    source_view: view_label.to_string(),
                                    base_entry: Some(b_entry.clone()),
                                    local_entry: Some(l_entry.clone()),
                                    incoming_entry: Some(i_entry.clone()),
                                },
                            );
                        } else {
                            let any_changed = l_mode_changed
                                || i_mode_changed
                                || l_uid_changed
                                || i_uid_changed
                                || l_gid_changed
                                || i_gid_changed
                                || l_xattrs_changed
                                || i_xattrs_changed;
                            if any_changed {
                                let mut merged = l_entry.clone();
                                if i_mode_changed {
                                    merged.mode = i_entry.mode;
                                }
                                if i_uid_changed {
                                    merged.uid = i_entry.uid;
                                }
                                if i_gid_changed {
                                    merged.gid = i_entry.gid;
                                }
                                if i_xattrs_changed {
                                    merged.xattrs = i_entry.xattrs.clone();
                                }
                                guard.wal.dirty.insert(
                                    path.clone(),
                                    DirtyEntry::MetadataOnlyFile { entry: merged },
                                );
                                auto_merged_paths.push(path);
                            }
                        }
                    } else if b.is_none() && l.is_some() && i.is_some() {
                        let l_entry = l.unwrap();
                        let i_entry = i.unwrap();
                        let meta_differ = l_entry.mode != i_entry.mode
                            || l_entry.uid != i_entry.uid
                            || l_entry.gid != i_entry.gid
                            || l_entry.xattrs != i_entry.xattrs;
                        if meta_differ {
                            conflict_paths.push(path.clone());
                            guard.wal.conflicts.insert(
                                path.clone(),
                                MergeConflict {
                                    path,
                                    kind: ConflictKind::AddAdd,
                                    source_view: view_label.to_string(),
                                    base_entry: None,
                                    local_entry: Some(l_entry.clone()),
                                    incoming_entry: Some(i_entry.clone()),
                                },
                            );
                        } else {
                            guard.wal.dirty.insert(
                                path.clone(),
                                DirtyEntry::MetadataOnlyFile { entry: l_entry.clone() },
                            );
                        }
                    }
                }

                (bh, lh, ih) if bh == lh && ih != bh => {
                    match i {
                        Some(inc_entry) => {
                            if inc_entry.kind == EntryKind::Directory {
                                guard.wal.dirty.insert(
                                    path.clone(),
                                    DirtyEntry::Directory {
                                        path: path.clone(),
                                        mode: inc_entry.mode,
                                        uid: inc_entry.uid,
                                        gid: inc_entry.gid,
                                        mtime_sec: inc_entry.mtime_sec,
                                        xattrs: inc_entry.xattrs.clone(),
                                    },
                                );
                            } else {
                                guard.wal.dirty.insert(
                                    path.clone(),
                                    DirtyEntry::MetadataOnlyFile {
                                        entry: inc_entry.clone(),
                                    },
                                );
                            }
                            auto_merged_paths.push(path);
                        }
                        None => {
                            guard.wal.dirty.insert(
                                path.clone(),
                                DirtyEntry::Whiteout {
                                    path: path.clone(),
                                    mtime_sec: now,
                                },
                            );
                            auto_merged_paths.push(path);
                        }
                    }
                }

                (bh, lh, ih) if bh == ih && lh != bh => {
                    match l {
                        Some(loc_entry) => {
                            if loc_entry.kind != EntryKind::Directory {
                                guard.wal.dirty.insert(
                                    path.clone(),
                                    DirtyEntry::MetadataOnlyFile {
                                        entry: loc_entry.clone(),
                                    },
                                );
                            }
                        }
                        None => {
                            guard.wal.dirty.insert(
                                path.clone(),
                                DirtyEntry::Whiteout {
                                    path: path.clone(),
                                    mtime_sec: now,
                                },
                            );
                        }
                    }
                }

                (bh, lh, ih) => {
                    let kind = match (bh.is_some(), lh.is_some(), ih.is_some()) {
                        (false, true, true) => ConflictKind::AddAdd,
                        (true, true, false) => ConflictKind::ModifyDelete,
                        (true, false, true) => ConflictKind::DeleteModify,
                        _ => ConflictKind::ModifyModify,
                    };
                    conflict_paths.push(path.clone());
                    guard.wal.conflicts.insert(
                        path.clone(),
                        MergeConflict {
                            path,
                            kind,
                            source_view: view_label.to_string(),
                            base_entry: b.cloned(),
                            local_entry: l.cloned(),
                            incoming_entry: i.cloned(),
                        },
                    );
                }
            }
        }

        guard.wal.pending_merge_parent = Some(src_head_id.to_string());
        guard.wal.pending_merge_source_view = Some(view_label.to_string());
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();

        Ok(MergeReport {
            target_view: self.view_name.clone(),
            source_view: view_label.to_string(),
            lca_layer_id: lca_id,
            auto_merged_paths,
            conflict_paths,
        })
    }

    /// Resolve a file conflict in `.tarfs/merge/` using `Local`, `Incoming`, or `Both`.
    pub fn resolve_conflict(&self, path: &str, resolution: ConflictResolution) -> Result<()> {
        let rel = normalize_rel_path(path);
        let mut guard = self.inner.lock_checked()?;
        let conflict = guard
            .wal
            .conflicts
            .remove(&rel)
            .ok_or_else(|| anyhow!("No active merge conflict for path '{rel}'"))?;
        let now = Utc::now().timestamp();

        match resolution {
            ConflictResolution::Local => {
                if let Some(loc) = conflict.local_entry {
                    guard
                        .wal
                        .dirty
                        .insert(rel.clone(), DirtyEntry::MetadataOnlyFile { entry: loc });
                } else {
                    guard.wal.dirty.insert(
                        rel,
                        DirtyEntry::Whiteout {
                            path: conflict.path,
                            mtime_sec: now,
                        },
                    );
                }
            }
            ConflictResolution::Incoming => {
                if let Some(inc) = conflict.incoming_entry {
                    guard
                        .wal
                        .dirty
                        .insert(rel.clone(), DirtyEntry::MetadataOnlyFile { entry: inc });
                } else {
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::Whiteout {
                            path: rel,
                            mtime_sec: now,
                        },
                    );
                }
            }
            ConflictResolution::Both => {
                if let Some(loc) = conflict.local_entry {
                    guard
                        .wal
                        .dirty
                        .insert(rel.clone(), DirtyEntry::MetadataOnlyFile { entry: loc });
                }
                if let Some(mut inc) = conflict.incoming_entry {
                    let side_by_side_path = format!("{rel}.incoming-{}", conflict.source_view);
                    inc.path = side_by_side_path.clone();
                    guard.wal.dirty.insert(
                        side_by_side_path,
                        DirtyEntry::MetadataOnlyFile { entry: inc },
                    );
                }
            }
        }

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn getxattr(&self, path: &str, name: &str) -> Result<Vec<u8>> {
        let rel = normalize_rel_path(path);
        match name {
            "user.tarfs.status" => {
                let attr = self.getattr(&rel)?;
                return Ok(attr.status.as_str().as_bytes().to_vec());
            }
            "user.tarfs.view" => {
                return Ok(self.view_name.as_bytes().to_vec());
            }
            "user.tarfs.layer" => {
                let attr = self.getattr(&rel)?;
                return Ok(attr
                    .blob_layer_id
                    .unwrap_or_else(|| "cow_upper".to_string())
                    .into_bytes());
            }
            _ => {}
        }

        let guard = self.inner.lock_checked()?;
        let resolved_dirty = guard
            .wal
            .dirty
            .get(&rel)
            .or_else(|| guard.frozen_overlay.as_ref().and_then(|f| f.dirty.get(&rel)));
        if let Some(dirty) = resolved_dirty {
            match dirty {
                DirtyEntry::StagedFile { xattrs, .. } => {
                    if let Some(val) = xattrs.get(name) {
                        return Ok(val.clone());
                    }
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    if let Some(val) = entry.xattrs.get(name) {
                        return Ok(val.clone());
                    }
                }
                DirtyEntry::Directory { xattrs, .. } => {
                    if let Some(val) = xattrs.get(name) {
                        return Ok(val.clone());
                    }
                }
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
                _ => {}
            }
        } else if let Some(entry) = guard.composite.get_entry(&rel)? {
            if let Some(val) = entry.xattrs.get(name) {
                return Ok(val.clone());
            }
        } else {
            return Err(anyhow!("ENOENT: Path '{rel}' not found"));
        }

        Err(anyhow!("ENOATTR: Extended attribute '{name}' not found"))
    }

    pub fn setxattr(&self, path: &str, name: &str, value: &[u8]) -> Result<()> {
        let rel = normalize_rel_path(path);
        let val_str = String::from_utf8_lossy(value).trim().to_string();
        if name == "user.tarfs.action" {
            return self.execute_control_action(&val_str);
        }
        if name == "user.tarfs.resolve" {
            let res = match val_str.as_str() {
                "local" => ConflictResolution::Local,
                "incoming" => ConflictResolution::Incoming,
                "both" => ConflictResolution::Both,
                other => return Err(anyhow!("Invalid resolution strategy: {other}")),
            };
            return self.resolve_conflict(&rel, res);
        }
        if name.starts_with("user.tarfs.") {
            return Err(anyhow!("EPERM: Cannot set read-only system xattr '{name}'"));
        }
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: Cannot set xattr on virtual namespace"));
        }

        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        if let Some(dirty) = guard.wal.dirty.get_mut(&rel) {
            match dirty {
                DirtyEntry::StagedFile {
                    xattrs,
                    mtime_sec,
                    ..
                } => {
                    xattrs.insert(name.to_string(), value.to_vec());
                    *mtime_sec = now;
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    entry.xattrs.insert(name.to_string(), value.to_vec());
                    entry.mtime_sec = now;
                }
                DirtyEntry::Directory {
                    xattrs,
                    mtime_sec,
                    ..
                } => {
                    xattrs.insert(name.to_string(), value.to_vec());
                    *mtime_sec = now;
                }
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
                DirtyEntry::Symlink { .. } => {
                    return Err(anyhow!("ENOTSUP: Symlink xattrs not supported"));
                }
            }
        } else if let Some(mut lower_entry) = guard.composite.get_entry(&rel)? {
            if lower_entry.kind == EntryKind::Directory {
                let mut xattrs = lower_entry.xattrs;
                xattrs.insert(name.to_string(), value.to_vec());
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::Directory {
                        path: rel.clone(),
                        mode: lower_entry.mode,
                        uid: lower_entry.uid,
                        gid: lower_entry.gid,
                        mtime_sec: now,
                        xattrs,
                    },
                );
            } else if lower_entry.kind == EntryKind::Symlink {
                return Err(anyhow!("ENOTSUP: Symlink xattrs not supported"));
            } else {
                lower_entry
                    .xattrs
                    .insert(name.to_string(), value.to_vec());
                lower_entry.mtime_sec = now;
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::MetadataOnlyFile { entry: lower_entry },
                );
            }
        } else {
            return Err(anyhow!("ENOENT: Path '{rel}' not found"));
        }

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn listxattr(&self, path: &str) -> Result<Vec<String>> {
        let rel = normalize_rel_path(path);
        let mut out = vec![
            "user.tarfs.status".to_string(),
            "user.tarfs.view".to_string(),
            "user.tarfs.layer".to_string(),
        ];
        let guard = self.inner.lock_checked()?;

        let resolved_dirty = guard
            .wal
            .dirty
            .get(&rel)
            .or_else(|| guard.frozen_overlay.as_ref().and_then(|f| f.dirty.get(&rel)));
        if let Some(dirty) = resolved_dirty {
            match dirty {
                DirtyEntry::StagedFile { xattrs, .. } => {
                    for k in xattrs.keys() {
                        out.push(k.clone());
                    }
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    for k in entry.xattrs.keys() {
                        out.push(k.clone());
                    }
                }
                DirtyEntry::Directory { xattrs, .. } => {
                    for k in xattrs.keys() {
                        out.push(k.clone());
                    }
                }
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
                _ => {}
            }
        } else if let Some(entry) = guard.composite.get_entry(&rel)? {
            for k in entry.xattrs.keys() {
                out.push(k.clone());
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    pub fn removexattr(&self, path: &str, name: &str) -> Result<()> {
        let rel = normalize_rel_path(path);
        if name.starts_with("user.tarfs.") {
            return Err(anyhow!("EPERM: Cannot remove system xattr '{name}'"));
        }
        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        if let Some(dirty) = guard.wal.dirty.get_mut(&rel) {
            match dirty {
                DirtyEntry::StagedFile {
                    xattrs,
                    mtime_sec,
                    ..
                } => {
                    if xattrs.remove(name).is_some() {
                        *mtime_sec = now;
                    } else {
                        return Err(anyhow!("ENOATTR: Extended attribute '{name}' not found"));
                    }
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    if entry.xattrs.remove(name).is_some() {
                        entry.mtime_sec = now;
                    } else {
                        return Err(anyhow!("ENOATTR: Extended attribute '{name}' not found"));
                    }
                }
                DirtyEntry::Directory {
                    xattrs,
                    mtime_sec,
                    ..
                } => {
                    if xattrs.remove(name).is_some() {
                        *mtime_sec = now;
                    } else {
                        return Err(anyhow!("ENOATTR: Extended attribute '{name}' not found"));
                    }
                }
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
                _ => return Err(anyhow!("ENOATTR: Extended attribute '{name}' not found")),
            }
        } else if let Some(mut lower_entry) = guard.composite.get_entry(&rel)? {
            if lower_entry.xattrs.remove(name).is_some() {
                lower_entry.mtime_sec = now;
                if lower_entry.kind == EntryKind::Directory {
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::Directory {
                            path: rel.clone(),
                            mode: lower_entry.mode,
                            uid: lower_entry.uid,
                            gid: lower_entry.gid,
                            mtime_sec: now,
                            xattrs: lower_entry.xattrs,
                        },
                    );
                } else {
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::MetadataOnlyFile { entry: lower_entry },
                    );
                }
            } else {
                return Err(anyhow!("ENOATTR: Extended attribute '{name}' not found"));
            }
        } else {
            return Err(anyhow!("ENOENT: Path '{rel}' not found"));
        }

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn execute_control_action(&self, action_spec: &str) -> Result<()> {
        if let Some(msg) = action_spec.strip_prefix("snapshot:") {
            self.snapshot(msg, false)?;
            return Ok(());
        }
        if action_spec == "snapshot" {
            self.snapshot("Snapshot triggered via extension", false)?;
            return Ok(());
        }
        if let Some(src_view) = action_spec.strip_prefix("merge:") {
            self.merge_from(src_view.trim())?;
            return Ok(());
        }
        if let Some(new_view) = action_spec.strip_prefix("clone:") {
            let new_view = new_view.trim();
            if new_view.is_empty() {
                return Err(anyhow!("Missing new view name in clone action"));
            }
            self.clone_to(new_view)?;
            return Ok(());
        }
        if let Some(dest) = action_spec.strip_prefix("backup:") {
            let dest_opt = if dest.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(dest.trim()))
            };
            self.backup(dest_opt.as_deref())?;
            return Ok(());
        }
        if action_spec == "backup" {
            self.backup(None)?;
            return Ok(());
        }
        if let Some(rest) = action_spec.strip_prefix("resolve:") {
            let parts: Vec<&str> = rest.rsplitn(2, ':').collect();
            if parts.len() == 2 {
                let strategy = match parts[0] {
                    "local" => ConflictResolution::Local,
                    "incoming" => ConflictResolution::Incoming,
                    "both" => ConflictResolution::Both,
                    other => return Err(anyhow!("Invalid resolve strategy: {other}")),
                };
                let target_path = parts[1];
                self.resolve_conflict(target_path, strategy)?;
                return Ok(());
            }
        }
        Err(anyhow!("Unknown TarFS control action: '{action_spec}'"))
    }

    pub fn backup(&self, external_dest: Option<&Path>) -> Result<BackupReport> {
        self.backup_with_phase_hook(external_dest, None)
    }

    pub(crate) fn backup_with_phase_hook(
        &self,
        external_dest: Option<&Path>,
        phase_hook: Option<&dyn Fn(&str) -> Result<()>>,
    ) -> Result<BackupReport> {
        let snapshot_taken = if self.dirty_count() > 0 {
            Some(self.snapshot("Auto-snapshot before backup", false)?)
        } else {
            None
        };

        struct TempVerifyDirGuard(PathBuf);
        impl Drop for TempVerifyDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let _temp_verify_dir = {
            let p = self
                .cache_dir
                .join(format!("backup_verify_{}", Uuid::new_v4().simple()));
            create_dir_all_private(&p)?;
            create_dir_all_private(&p.join("layers"))?;
            TempVerifyDirGuard(p)
        };
        let remote_verify_root: &Path = &_temp_verify_dir.0;

        // Acquire per-destination cross-process lock BEFORE capturing source heads or
        // installing layers, and hold it through unreachable-layer pruning so concurrent backups
        // to the same destination are strictly serialized.
        let _dest_lock = if let Some(dest) = external_dest {
            create_dir_all_private(dest)?;
            Some(crate::provider::ProcessLock::acquire(
                &dest.join("locks"),
                "backup-dest",
            )?)
        } else {
            None
        };

        // Capture each source view's exact encrypted `.head.enc` bytes alongside its
        // authenticated `ViewHead` under `head-<view>` lock in a single pass. All closure
        // derivation and head publication uses these exact captured bytes (never re-reading
        // `vault_dir/heads/` later during publication).
        let captured_heads: Vec<(ViewHead, Vec<u8>)> = if external_dest.is_some() {
            let heads_dir = self.vault_dir.join("heads");
            let mut view_names = Vec::new();
            if heads_dir.is_dir() {
                for entry in fs::read_dir(&heads_dir)? {
                    let entry = entry?;
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if let Some(vn) = fname.strip_suffix(".head.enc") {
                        tarfs_tar::validate::validate_id("view name", vn)?;
                        view_names.push(vn.to_string());
                    }
                }
            }
            view_names.sort();

            let locks_dir = self.vault_dir.join("locks");
            let mut captured = Vec::with_capacity(view_names.len());
            for vn in view_names {
                let _head_lock =
                    crate::provider::ProcessLock::acquire(&locks_dir, &format!("head-{vn}"))?;
                let head_path = heads_dir.join(format!("{vn}.head.enc"));
                match fs::read(&head_path) {
                    Ok(raw_bytes) => {
                        let vh = ViewHead::decrypt_from_bytes(&self.master_key, &vn, &raw_bytes)
                            .with_context(|| {
                                format!("Failed to authenticate source view head '{vn}' during backup")
                            })?;
                        captured.push((vh, raw_bytes));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        // View was deleted concurrently before we acquired its head lock.
                        continue;
                    }
                    Err(e) => {
                        return Err(anyhow::Error::new(e).context(format!(
                            "Failed to read source view head {:?}",
                            head_path
                        )));
                    }
                }
            }
            captured
        } else {
            let guard = self.inner.lock_checked()?;
            vec![(guard.head.clone(), Vec::new())]
        };

        let head_id = captured_heads
            .iter()
            .find(|(vh, _)| vh.view_name == self.view_name)
            .and_then(|(vh, _)| vh.head_layer_id.clone())
            .or_else(|| self.head_layer_id());
        let export_head_ids: Vec<String> = captured_heads
            .iter()
            .filter_map(|(h, _)| h.head_layer_id.clone())
            .collect();

        let mut layers_to_verify = std::collections::BTreeSet::new();
        let verified_layers = if !export_head_ids.is_empty() {
            let dag = LayerDag::load_reachable_with_cache(
                &self.vault_dir,
                &self.master_key,
                &export_head_ids,
                self.layer_cache().map(|c| c.as_ref()),
            )?;
            layers_to_verify.extend(dag.layers.keys().cloned());
            for idx in dag.layers.values() {
                for entry in &idx.entries {
                    if !entry.blob_layer_id.is_empty() {
                        layers_to_verify.insert(entry.blob_layer_id.clone());
                    }
                }
            }

            let provider_opt = self.remote_provider();
            for lid in &layers_to_verify {
                let local_tar = self.vault_dir.join("layers").join(format!("{lid}.tar"));
                let verify_root = if local_tar.exists() {
                    &self.vault_dir
                } else {
                    let provider = provider_opt.as_ref().ok_or_else(|| {
                        anyhow!("Backup verification failed: missing {:?}", local_tar)
                    })?;
                    let staged_tar = remote_verify_root.join("layers").join(format!("{lid}.tar"));
                    let tmp_tar = tarfs_tar::fsutil::temp_sibling(&staged_tar);
                    let res = (|| -> Result<()> {
                        let mut out = tarfs_tar::fsutil::create_new_private(&tmp_tar)?;
                        let found = provider.get_layer_tar_stream(lid, &mut out)?;
                        if !found {
                            return Err(anyhow!(
                                "Backup verification failed: missing remote layer '{lid}.tar'"
                            ));
                        }
                        out.sync_all()?;
                        tarfs_tar::fsutil::commit_temp(&tmp_tar, &staged_tar, true)?;
                        Ok(())
                    })();
                    tarfs_tar::fsutil::cleanup_on_err(res, &[&tmp_tar])?;

                    let staged_idx = remote_verify_root.join("layers").join(format!("{lid}.idx.enc"));
                    let local_idx = self.vault_dir.join("layers").join(format!("{lid}.idx.enc"));
                    if local_idx.exists() {
                        let bytes = fs::read(&local_idx)?;
                        tarfs_tar::fsutil::atomic_write(&staged_idx, &bytes)?;
                    } else if let Some(idx_bytes) = provider.get_layer_idx(lid)? {
                        tarfs_tar::fsutil::atomic_write(&staged_idx, &idx_bytes)?;
                    } else {
                        return Err(anyhow!(
                            "Backup verification failed: missing remote layer index '{lid}.idx.enc'"
                        ));
                    }
                    remote_verify_root
                };

                let tar_path = verify_root.join("layers").join(format!("{lid}.tar"));
                let meta = fs::metadata(&tar_path).with_context(|| {
                    format!("Backup verification failed reading {:?}", tar_path)
                })?;
                if meta.len() == 0 {
                    return Err(anyhow!(
                        "Backup verification failed: {:?} is empty/corrupt",
                        tar_path
                    ));
                }
                load_layer_index_with_recovery(verify_root, &self.master_key, lid)
                    .with_context(|| {
                        format!("Backup verification failed for layer index {:?}", lid)
                    })?;
                rebuild_index_from_tar(verify_root, &self.master_key, lid)
                    .with_context(|| {
                        format!("Backup verification failed verifying tar archive {:?}", tar_path)
                    })?;
            }
            layers_to_verify.len()
        } else {
            0
        };

        let backups_dir = self.vault_dir.join("backups");
        create_dir_all_private(&backups_dir)?;
        let backup_manifest_path = backups_dir.join(format!(
            "backup_{}_{}.json",
            self.view_name,
            Utc::now().format("%Y%m%d%H%M%S")
        ));
        let manifest_json = serde_json::json!({
            "view_name": self.view_name,
            "head_layer_id": head_id,
            "verified_layers": verified_layers,
            "timestamp": Utc::now().to_rfc3339(),
        });
        let manifest_bytes = serde_json::to_vec_pretty(&manifest_json)?;
        tarfs_tar::fsutil::atomic_write(&backup_manifest_path, &manifest_bytes)?;

        let mut synced_destination = None;
        if let Some(dest) = external_dest {
            // Ordered in-place publication protocol:
            // 1. Ensure destination directories and verified tarfs.vault header exist.
            // 2. Install and verify every required layer/index pair in dest/layers/ via temp+rename
            //    and sync_dir BEFORE publishing or removing any view head.
            // 3. Atomically replace each view head one at a time and sync dest/heads/.
            // 4. Write backup manifests.
            // 5. Remove stale heads only after all desired heads are committed.
            // 6. Prune unreachable layers last, only after stale heads are gone.
            let dest_layers_dir = dest.join("layers");
            let dest_heads_dir = dest.join("heads");
            let dest_backups_dir = dest.join("backups");
            create_dir_all_private(dest)?;
            create_dir_all_private(&dest_layers_dir)?;
            create_dir_all_private(&dest_heads_dir)?;
            create_dir_all_private(&dest_backups_dir)?;

            let vault_hdr = self.vault_dir.join("tarfs.vault");
            if vault_hdr.exists() {
                let hdr_bytes = fs::read(&vault_hdr)?;
                tarfs_tar::fsutil::atomic_write(&dest.join("tarfs.vault"), &hdr_bytes)?;
            }
            tarfs_crypto::VaultHeader::load_from_file(&dest.join("tarfs.vault"))
                .with_context(|| "Failed to verify backup destination tarfs.vault")?;

            // Step 2: Install all required immutable layer/index pairs into dest/layers/
            // (from local vault_dir or remote_verify_root if streamed) and verify each in dest.
            for lid in &layers_to_verify {
                for ext in ["tar", "idx.enc"] {
                    let local_src = self.vault_dir.join("layers").join(format!("{lid}.{ext}"));
                    let src_file = if local_src.is_file() {
                        local_src
                    } else {
                        remote_verify_root.join("layers").join(format!("{lid}.{ext}"))
                    };
                    let dst_file = dest_layers_dir.join(format!("{lid}.{ext}"));
                    let tmp_dst = tarfs_tar::fsutil::temp_sibling(&dst_file);
                    let res = (|| -> Result<()> {
                        fs::copy(&src_file, &tmp_dst)?;
                        let f = fs::OpenOptions::new().read(true).open(&tmp_dst)?;
                        f.sync_all()?;
                        tarfs_tar::fsutil::commit_temp(&tmp_dst, &dst_file, true)?;
                        Ok(())
                    })();
                    tarfs_tar::fsutil::cleanup_on_err(res, &[&tmp_dst])?;
                }
                let dest_tar = dest_layers_dir.join(format!("{lid}.tar"));
                let meta = fs::metadata(&dest_tar).with_context(|| {
                    format!("Backup destination verification failed reading {:?}", dest_tar)
                })?;
                if meta.len() == 0 {
                    return Err(anyhow!(
                        "Backup destination verification failed: {:?} is empty/corrupt",
                        dest_tar
                    ));
                }
                load_layer_index_with_recovery(dest, &self.master_key, lid).with_context(|| {
                    format!("Backup destination verification failed for layer index {:?}", lid)
                })?;
                rebuild_index_from_tar(dest, &self.master_key, lid).with_context(|| {
                    format!("Backup destination verification failed for tar {:?}", dest_tar)
                })?;
            }
            tarfs_tar::fsutil::sync_dir(&dest_layers_dir)?;
            if let Some(hook) = phase_hook {
                hook("after_layers_installed")?;
            }

            // Step 3: Atomically publish each view's exact captured head bytes one at a time
            // (never re-reading `vault_dir/heads/`), verifying the written head matches the
            // captured `head_layer_id`.
            for (vh, raw_head_bytes) in &captured_heads {
                let dst_head = dest_heads_dir.join(format!("{}.head.enc", vh.view_name));
                tarfs_tar::fsutil::atomic_write(&dst_head, raw_head_bytes)?;
                tarfs_tar::fsutil::sync_dir(&dest_heads_dir)?;
                let verified_head =
                    ViewHead::load(dest, &vh.view_name, &self.master_key).with_context(|| {
                        format!("Failed to verify backup destination head '{}'", vh.view_name)
                    })?;
                if verified_head.head_layer_id != vh.head_layer_id {
                    return Err(anyhow!(
                        "Backup destination head '{}' mismatch after write: expected {:?}, got {:?}",
                        vh.view_name,
                        vh.head_layer_id,
                        verified_head.head_layer_id
                    ));
                }
                if let Some(hook) = phase_hook {
                    hook(&format!("after_head_published:{}", vh.view_name))?;
                }
            }

            // Step 4: Write backup manifests.
            let src_backups = self.vault_dir.join("backups");
            if src_backups.exists() {
                for entry in fs::read_dir(&src_backups)? {
                    let entry = entry?;
                    if entry.file_type()?.is_file() {
                        let bytes = fs::read(entry.path())?;
                        tarfs_tar::fsutil::atomic_write(
                            &dest_backups_dir.join(entry.file_name()),
                            &bytes,
                        )?;
                    }
                }
                tarfs_tar::fsutil::sync_dir(&dest_backups_dir)?;
            }

            // Step 5: Remove stale heads only after all desired heads are committed.
            let expected_head_files: std::collections::HashSet<String> = captured_heads
                .iter()
                .map(|(h, _)| format!("{}.head.enc", h.view_name))
                .collect();
            for entry in fs::read_dir(&dest_heads_dir)? {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.ends_with(".head.enc") && !expected_head_files.contains(&fname) {
                    crate::provider::safe_remove_file(&entry.path())?;
                }
            }
            tarfs_tar::fsutil::sync_dir(&dest_heads_dir)?;
            if let Some(hook) = phase_hook {
                hook("after_stale_heads_removed")?;
            }

            // Step 6: Re-derive the active retained layer closure from the authenticated heads
            // currently present in `dest/heads/` under `backup-dest` lock, and prune unreachable
            // layers last.
            let dest_heads = ViewHead::list_views(dest, &self.master_key)?;
            let dest_head_ids: Vec<String> = dest_heads
                .iter()
                .filter_map(|h| h.head_layer_id.clone())
                .collect();
            let mut dest_retained_layers = std::collections::BTreeSet::new();
            if !dest_head_ids.is_empty() {
                let dest_dag =
                    LayerDag::load_reachable_with_cache(dest, &self.master_key, &dest_head_ids, None)?;
                for (lid, idx) in &dest_dag.layers {
                    dest_retained_layers.insert(lid.clone());
                    for entry in &idx.entries {
                        if !entry.blob_layer_id.is_empty() {
                            dest_retained_layers.insert(entry.blob_layer_id.clone());
                        }
                    }
                }
            }
            for entry in fs::read_dir(&dest_layers_dir)? {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                let lid_opt = fname
                    .strip_suffix(".tar")
                    .or_else(|| fname.strip_suffix(".idx.enc"));
                if let Some(lid) = lid_opt {
                    if !dest_retained_layers.contains(lid) {
                        crate::provider::safe_remove_file(&entry.path())?;
                    }
                }
            }
            tarfs_tar::fsutil::sync_dir(&dest_layers_dir)?;
            if let Some(hook) = phase_hook {
                hook("after_layers_pruned")?;
            }

            synced_destination = Some(dest.to_path_buf());
        }

        Ok(BackupReport {
            view_name: self.view_name.clone(),
            snapshot_taken,
            verified_layers,
            backup_manifest_path,
            synced_destination,
        })
    }
}
