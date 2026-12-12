//! `TarFsView`: Core POSIX Union VFS operations, Full-File Copy-on-Write (`upper/`),
//! Zero-Copy Renames, and Virtual `.tarfs/` Control & Merging Namespace synthesis.

use tarfs_crypto::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use chrono::Utc;
use lru::LruCache;
use std::collections::{ BTreeMap, BTreeSet, HashMap };
use std::fs;
use std::io::{ Read, Seek, SeekFrom, Write };
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{ AtomicBool, Ordering };
use std::sync::{ Arc, Condvar, Mutex };
use std::time::{ Duration, Instant };
use tarfs_crypto::MasterKey;
use tarfs_tar::{
    fsutil::{ atomic_write, create_dir_all_private },
    normalize_rel_path,
    split_parent_name,
    validate::validate_rel_path,
    CompositeIndexDb,
    EntryKind,
    IndexedTarReader,
    LayerCache,
    LayerDag,
    LayerEntry,
    LayerHandleGuard,
    ViewHead,
};
use uuid::Uuid;

use crate::types::{ DirtyEntry, FileSyncStatus, MergeConflict, VfsAttr, ViewWalState };

/// Read-only frozen `upper_gen1` overlay while a background WAN snapshot upload is in flight.
#[derive(Clone)]
pub(crate) struct FrozenOverlay {
    pub(crate) dirty: HashMap<String, DirtyEntry>,
    pub(crate) frozen_dir: PathBuf,
}

/// Internal mutable state of a mounted or active `TarFsView`.
pub(crate) struct ViewInner {
    pub(crate) head: ViewHead,
    pub(crate) composite: CompositeIndexDb,
    pub(crate) wal: ViewWalState,
    pub(crate) frozen_overlay: Option<FrozenOverlay>,
}

/// Represents a single Mount Point / View (e.g. `main`, `laptop`) backed by a TarFS Vault.
pub struct TarFsView {
    pub view_name: String,
    pub vault_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub(crate) master_key: MasterKey,
    pub(crate) tar_reader: Arc<IndexedTarReader>,
    pub(crate) inner: Mutex<ViewInner>,
    pub(crate) remote_provider: Mutex<Option<Arc<dyn crate::provider::RemoteStorageProvider>>>,
    pub(crate) stream_mode: AtomicBool,
    pub(crate) sibling_tips: Mutex<Vec<String>>,
    pub(crate) machine_id: Mutex<Option<String>>,
    pub(crate) session_id: Mutex<Option<String>>,
    pub(crate) session_lock: Mutex<Option<Arc<crate::provider::ProcessLock>>>,
    pub(crate) attr_cache: Mutex<LruCache<String, VfsAttr>>,
    pub(crate) writable_tracker: Arc<WritableHandleTracker>,
}

mod handle;
mod namespace_ops;
mod read_ops;
mod write_ops;




pub use self::handle::{VfsFileHandle, WritableHandleGuard, VFS_O_DIRECT};
pub(crate) use self::handle::WritableHandleTracker;

impl TarFsView {
    pub fn open(
        vault_dir: PathBuf,
        cache_root: PathBuf,
        view_name: &str,
        master_key: MasterKey,
        tar_reader: Arc<IndexedTarReader>,
    ) -> Result<Arc<Self>> {
        let view_cache_dir = cache_root.join("views").join(view_name);
        create_dir_all_private(&view_cache_dir.join("upper"))?;

        let head_path = vault_dir.join("heads").join(format!("{view_name}.head.enc"));
        let head = match ViewHead::load(&vault_dir, view_name, &master_key) {
            Ok(h) => {
                if let Some(c) = tar_reader.layer_cache() {
                    let _ = c.cache_view_head(&master_key, &h);
                }
                h
            }
            Err(load_err) => {
                match fs::symlink_metadata(&head_path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(load_err).with_context(|| {
                                format!(
                                    "View head path {:?} is a symlink, which is not permitted for authenticated head files",
                                    head_path
                                )
                            });
                        }
                        return Err(load_err).with_context(|| {
                            format!(
                                "Failed to load corrupt or unreadable view head '{view_name}' from {:?}",
                                head_path
                            )
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        // Confirmed absent on disk
                    }
                    Err(e) => {
                        return Err(anyhow::Error::new(e)).with_context(|| {
                            format!(
                                "Failed to query filesystem metadata for view head {:?}",
                                head_path
                            )
                        });
                    }
                }
                let cached = if let Some(c) = tar_reader.layer_cache() {
                    c.load_cached_head(&master_key, view_name)?
                } else {
                    None
                };

                match cached {
                    Some(h) => h,
                    None => {
                        if tar_reader.is_offline() || !vault_dir.exists() {
                            return Err(load_err).with_context(|| {
                                format!("Cannot open view '{view_name}': vault is offline and no cached head exists")
                            });
                        }
                        let h = ViewHead {
                            view_name: view_name.to_string(),
                            head_layer_id: None,
                            parent_heads: Vec::new(),
                            generation: 0,
                            updated_at: Utc::now().to_rfc3339(),
                        };
                        h.save(&vault_dir, &master_key)?;
                        if let Some(c) = tar_reader.layer_cache() {
                            let _ = c.cache_view_head(&master_key, &h);
                        }
                        h
                    }
                }
            }
        };

        let mut composite = CompositeIndexDb::open(&view_cache_dir.join("composite.db"))?;
        if let Some(ref head_id) = head.head_layer_id {
            let dag = LayerDag::load_reachable_with_cache(
                &vault_dir,
                &master_key,
                &[head_id.clone()],
                tar_reader.layer_cache().map(|c| c.as_ref()),
            )?;
            let tree = dag.materialize_tree(Some(head_id))?;
            composite.rebuild_from_tree(&tree)?;
        } else {
            composite.rebuild_from_tree(&HashMap::new())?;
        }

        let wal_path = view_cache_dir.join("wal.json");
        let mut wal: ViewWalState = if wal_path.exists() {
            let data = fs::read_to_string(&wal_path)
                .with_context(|| format!("Failed to read WAL from {:?}", wal_path))?;
            serde_json::from_str(&data)
                .with_context(|| format!("Failed to deserialize WAL from {:?}", wal_path))?
        } else {
            ViewWalState::default()
        };

        // Recover un-overwritten upper_gen1 entries if a non-blocking snapshot crashed mid-upload.
        if let Some(frozen) = wal.frozen_overlay.take() {
            let frozen_dir = view_cache_dir.join("upper_frozen").join(&frozen.layer_id);
            let upper_dir = view_cache_dir.join("upper");
            create_dir_all_private(&upper_dir)?;
            for (k, entry) in frozen.dirty {
                if !wal.dirty.contains_key(&k) {
                    if let DirtyEntry::StagedFile { ref staging_file_name, .. } = entry {
                        let src = frozen_dir.join(staging_file_name);
                        let dst = upper_dir.join(staging_file_name);
                        if src.exists() {
                            fs::rename(&src, &dst)?;
                        }
                    }
                    wal.dirty.insert(k, entry);
                }
            }
            if wal.pending_merge_parent.is_none() {
                wal.pending_merge_parent = frozen.pending_merge_parent;
                wal.pending_merge_source_view = frozen.pending_merge_source_view;
            }
            let bytes = serde_json::to_vec_pretty(&wal)?;
            atomic_write(&wal_path, &bytes)?;
            let _ = fs::remove_dir_all(&frozen_dir);
        }

        let stream_mode = AtomicBool::new(tar_reader.is_stream_mode());
        let view = Arc::new(Self {
            view_name: view_name.to_string(),
            vault_dir,
            cache_dir: view_cache_dir,
            master_key,
            tar_reader,
            inner: Mutex::new(ViewInner {
                head,
                composite,
                wal,
                frozen_overlay: None,
            }),
            remote_provider: Mutex::new(None),
            stream_mode,
            sibling_tips: Mutex::new(Vec::new()),
            machine_id: Mutex::new(None),
            session_id: Mutex::new(None),
            session_lock: Mutex::new(None),
            attr_cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
            writable_tracker: Arc::new(WritableHandleTracker::new()),
        });
        view.restore_dirty_from_stash()?;
        Ok(view)
    }

    /// Returns the number of currently open writable `VfsFileHandle`s on this view.
    pub fn open_writable_handle_count(&self) -> usize {
        self.writable_tracker.current_count()
    }

    /// Block until all open writable `VfsFileHandle`s close, or return an error on timeout.
    pub fn wait_writable_handles_drained(&self, timeout: Duration) -> Result<()> {
        self.writable_tracker.wait_for_drain(timeout)
    }

    /// Retrieve the bound client identity (`(machine_id, session_id)`).
    pub fn client_identity(&self) -> (Option<String>, Option<String>) {
        (
            self.machine_id.lock_or_recover().clone(),
            self.session_id.lock_or_recover().clone(),
        )
    }

    /// Retrieve the bound session liveness lock, if any.
    pub fn session_lock(&self) -> Option<Arc<crate::provider::ProcessLock>> {
        self.session_lock.lock_or_recover().clone()
    }

    /// Set the bound client identity for this view.
    pub fn set_client_identity(&self, machine_id: &str, session_id: &str) {
        *self.machine_id.lock_or_recover() = Some(machine_id.to_string());
        *self.session_id.lock_or_recover() = Some(session_id.to_string());
    }

    /// Set the bound client identity and session liveness lock for this view.
    pub fn set_client_identity_and_lock(
        &self,
        machine_id: &str,
        session_id: &str,
        session_lock: Option<Arc<crate::provider::ProcessLock>>,
    ) {
        *self.machine_id.lock_or_recover() = Some(machine_id.to_string());
        *self.session_id.lock_or_recover() = Some(session_id.to_string());
        *self.session_lock.lock_or_recover() = session_lock;
    }

    /// Create an isolated, zero-copy clone of this view (`self` -> `new_view`).
    /// Fails safely if `new_view` already exists locally or in the remote provider.
    pub fn clone_to(&self, new_view: &str) -> Result<Arc<Self>> {
        self.clone_to_layer(new_view, None)
    }

    pub fn clone_to_layer(&self, new_view: &str, from_layer_id: Option<&str>) -> Result<Arc<Self>> {
        tarfs_tar::validate::validate_id("view name", new_view)?;
        let dest_head = self.vault_dir.join("heads").join(format!("{new_view}.head.enc"));
        match fs::symlink_metadata(&dest_head) {
            Ok(_) => {
                return Err(anyhow!("Cannot clone view: destination view '{new_view}' already exists"));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!("Failed to query filesystem metadata for {:?}", dest_head)));
            }
        }
        if let Some(ref provider) = self.remote_provider() {
            if provider.get_view_head(new_view)?.is_some() || !provider.list_view_heads(new_view)?.is_empty() {
                return Err(anyhow!("Cannot clone view: destination view '{new_view}' already exists on remote provider"));
            }
        }

        let src_head_id = if let Some(raw_lid) = from_layer_id.map(str::trim).filter(|s| !s.is_empty()) {
            tarfs_tar::validate::validate_id("layer id", raw_lid)?;
            let cur_head = self.head_layer_id().ok_or_else(|| {
                anyhow!(
                    "Cannot clone from snapshot '{raw_lid}': view '{}' has no committed snapshots",
                    self.view_name
                )
            })?;
            let dag = LayerDag::load_reachable_with_cache(
                &self.vault_dir,
                &self.master_key,
                &[cur_head],
                self.layer_cache().map(|c| c.as_ref()),
            )?;
            if !dag.layers.contains_key(raw_lid) {
                return Err(anyhow!(
                    "Snapshot layer '{raw_lid}' not found in view '{}' history",
                    self.view_name
                ));
            }
            Some(raw_lid.to_string())
        } else {
            self.head_layer_id()
        };
        let new_head = ViewHead {
            view_name: new_view.to_string(),
            head_layer_id: src_head_id.clone(),
            parent_heads: Vec::new(),
            generation: if src_head_id.is_some() { 1 } else { 0 },
            updated_at: Utc::now().to_rfc3339(),
        };
        new_head.save_no_replace(&self.vault_dir, &self.master_key)?;

        if let Some(ref provider) = self.remote_provider() {
            if let Some(ref hid) = new_head.head_layer_id {
                let enc = new_head.encrypt_to_bytes(&self.master_key)?;
                provider.publish_view_head(new_view, hid, &enc)?;
            }
        }

        let cache_root = self
            .cache_dir
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.cache_dir.clone());
        let cloned_view = Self::open(
            self.vault_dir.clone(),
            cache_root,
            new_view,
            self.master_key.clone(),
            self.tar_reader.clone(),
        )?;
        if let Some(ref provider) = self.remote_provider() {
            cloned_view.set_remote_provider(provider.clone());
        }
        Ok(cloned_view)
    }

    /// Return any active sibling DAG tips detected on the remote provider.
    pub fn sibling_tips(&self) -> Vec<String> {
        self.sibling_tips.lock_or_recover().clone()
    }

    /// Record active sibling DAG tips discovered for this view.
    pub fn set_sibling_tips(&self, tips: Vec<String>) {
        *self.sibling_tips.lock_or_recover() = tips;
    }

    /// Automatically merge all discovered unmerged sibling tips into the current view.
    pub fn merge_sibling_tips(&self) -> Result<Vec<crate::types::MergeReport>> {
        let siblings = self.sibling_tips();
        let mut reports = Vec::new();
        for sib in &siblings {
            let report = self.merge_from_head(sib, None)?;
            reports.push(report);
        }
        self.set_sibling_tips(Vec::new());
        Ok(reports)
    }

    /// Check if zero-local-tar stream mode is active.
    pub fn is_stream_mode(&self) -> bool {
        self.stream_mode.load(Ordering::Relaxed)
    }

    /// Return all backing storage directories associated with this view (vault, view cache, cache root, layer cache)
    /// to prevent mount paths from overlapping and destroying backing repository data.
    pub fn storage_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        roots.push(self.vault_dir.clone());
        roots.push(self.cache_dir.clone());
        if let Some(parent) = self.cache_dir.parent() {
            if let Some(cache_root) = parent.parent() {
                roots.push(cache_root.to_path_buf());
            }
        }
        if let Some(cache) = self.tar_reader.layer_cache() {
            roots.push(cache.cache_dir().to_path_buf());
        }
        roots
    }

    /// Enable or disable zero-local-tar stream mode on this view.
    pub fn set_stream_mode(&self, stream_mode: bool) {
        self.stream_mode.store(stream_mode, Ordering::SeqCst);
        self.tar_reader.set_stream_mode(stream_mode);
    }

    /// Configure an active remote storage provider on this view.
    pub fn set_remote_provider(&self, provider: Arc<dyn crate::provider::RemoteStorageProvider>) {
        *self.remote_provider.lock_or_recover() = Some(provider.clone());
        self.tar_reader.set_range_reader(Some(provider));
    }

    /// Retrieve the configured remote storage provider, if any.
    pub fn remote_provider(&self) -> Option<Arc<dyn crate::provider::RemoteStorageProvider>> {
        self.remote_provider.lock_or_recover().clone()
    }

    /// Enable or disable the decrypted `chunk_cache` on demand (enabled for FSKit/FileProvider,
    /// disabled for materialized projection mounts).
    pub fn set_chunk_cache_enabled(&self, enabled: bool) {
        self.tar_reader.set_chunk_cache_enabled(enabled);
    }

    pub fn is_chunk_cache_enabled(&self) -> bool {
        self.tar_reader.is_chunk_cache_enabled()
    }

    /// Enable or disable zero-duplicate-tar caching for Mode A (local cloud sync folder).
    pub fn set_bypass_cache_for_local_tar(&self, bypass: bool) {
        self.tar_reader.set_bypass_cache_for_local_tar(bypass);
    }

    pub fn is_bypass_cache_for_local_tar(&self) -> bool {
        self.tar_reader.is_bypass_cache_for_local_tar()
    }

    pub(crate) fn save_wal(&self, wal: &ViewWalState) -> Result<()> {
        let wal_path = self.cache_dir.join("wal.json");
        let bytes = serde_json::to_vec_pretty(wal)?;
        atomic_write(&wal_path, &bytes)?;
        Ok(())
    }

    pub(crate) fn upper_file_path(&self, staging_file_name: &str) -> PathBuf {
        self.cache_dir.join("upper").join(staging_file_name)
    }

    pub(crate) fn is_ancestor_whited_out(guard: &ViewInner, rel: &str) -> Option<String> {
        let mut prefix = String::new();
        let parts: Vec<&str> = rel.split('/').collect();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if let Some(d) = guard.wal.dirty.get(&prefix) {
                if matches!(d, DirtyEntry::Whiteout { .. }) {
                    return Some(prefix);
                }
            } else if let Some(ref frozen) = guard.frozen_overlay {
                if matches!(frozen.dirty.get(&prefix), Some(DirtyEntry::Whiteout { .. })) {
                    return Some(prefix);
                }
            }
        }
        None
    }

    /// Promote a `frozen_overlay` entry into `guard.wal.dirty` for mutation without disturbing
    /// `upper_frozen/<layer_id>/` (which may be read concurrently by a background snapshot upload).
    pub(crate) fn promote_frozen_entry_for_mutation(
        &self,
        guard: &mut ViewInner,
        rel: &str,
    ) -> Result<bool> {
        if guard.wal.dirty.contains_key(rel) {
            return Ok(false);
        }
        let Some((entry, frozen_dir)) = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(rel).cloned().map(|e| (e, f.frozen_dir.clone())))
        else {
            return Ok(false);
        };
        let promoted = match entry {
            DirtyEntry::StagedFile {
                path,
                staging_file_name,
                mode,
                uid,
                gid,
                mtime_sec,
                origin_existed,
                xattrs,
            } => {
                let new_staging = format!("{}.cow", Uuid::new_v4());
                let src = frozen_dir.join(&staging_file_name);
                let dst = self.upper_file_path(&new_staging);
                if src.exists() {
                    fs::copy(&src, &dst)?;
                }
                DirtyEntry::StagedFile {
                    path,
                    staging_file_name: new_staging,
                    mode,
                    uid,
                    gid,
                    mtime_sec,
                    origin_existed,
                    xattrs,
                }
            }
            other => other,
        };
        guard.wal.dirty.insert(rel.to_string(), promoted);
        Ok(true)
    }

    pub(crate) fn invalidate_attr_cache(&self, path: &str) {
        { let mut cache = self.attr_cache.lock_or_recover();
            cache.pop(path);
        }
    }

    pub(crate) fn clear_attr_cache(&self) {
        { let mut cache = self.attr_cache.lock_or_recover();
            cache.clear();
        }
    }

    pub fn head_layer_id(&self) -> Option<String> {
        self.inner.lock_or_recover().head.head_layer_id.clone()
    }

    pub(crate) fn reload_committed_head(&self, new_head: ViewHead) -> Result<()> {
        let mut guard = self.inner.lock_checked()?;
        let tree = if let Some(ref hid) = new_head.head_layer_id {
            let dag = LayerDag::load_reachable_with_cache(
                &self.vault_dir,
                &self.master_key,
                std::slice::from_ref(hid),
                self.layer_cache().map(|c| c.as_ref()),
            )?;
            dag.materialize_tree(Some(hid))?
        } else {
            HashMap::new()
        };
        guard.composite.rebuild_from_tree(&tree)?;
        guard.head = new_head;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn dirty_count(&self) -> usize {
        self.inner.lock_or_recover().wal.dirty.len()
    }

    pub fn try_dirty_count(&self) -> Option<usize> {
        self.inner.try_lock().ok().map(|g| g.wal.dirty.len())
    }

    pub fn try_conflict_count(&self) -> Option<usize> {
        self.inner.try_lock().ok().map(|g| g.wal.conflicts.len())
    }

    pub fn conflicts(&self) -> Vec<MergeConflict> {
        let guard = self.inner.lock_or_recover();
        let mut list: Vec<MergeConflict> = guard.wal.conflicts.values().cloned().collect();
        list.sort_by(|a, b| a.path.cmp(&b.path));
        list
    }

    pub fn dirty_entries(&self) -> HashMap<String, DirtyEntry> {
        self.inner.lock_or_recover().wal.dirty.clone()
    }

    // =========================================================================
    // Virtual `.tarfs/` Control & Merging Namespace Synthesis
    // =========================================================================

    /// Access the underlying layer cache, if configured.
    pub fn layer_cache(&self) -> Option<&Arc<LayerCache>> {
        self.tar_reader.layer_cache()
    }

    /// Access the underlying `IndexedTarReader`.
    pub fn tar_reader(&self) -> &Arc<IndexedTarReader> {
        &self.tar_reader
    }
}
