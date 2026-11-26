//! `TarFsView`: Core POSIX Union VFS operations, Full-File Copy-on-Write (`upper/`),
//! Zero-Copy Renames, and Virtual `.tarfs/` Control & Merging Namespace synthesis.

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

/// Tracks open writable `VfsFileHandle`s so background snapshot CoW overlay rotation
/// can drain active writable handles before freezing `upper_gen1`.
pub(crate) struct WritableHandleTracker {
    count: Mutex<usize>,
    drained: Condvar,
}

impl WritableHandleTracker {
    pub(crate) fn new() -> Self {
        Self {
            count: Mutex::new(0),
            drained: Condvar::new(),
        }
    }

    pub(crate) fn acquire(self: &Arc<Self>) -> WritableHandleGuard {
        let mut c = self.count.lock().unwrap();
        *c += 1;
        WritableHandleGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(crate) fn current_count(&self) -> usize {
        *self.count.lock().unwrap()
    }

    pub(crate) fn wait_for_drain(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut c = self.count.lock().unwrap();
        while *c > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!(
                    "Timed out waiting for {} open writable file handle(s) to drain before snapshot rotation",
                    *c
                ));
            }
            let (guard, _) = self.drained.wait_timeout(c, remaining).unwrap();
            c = guard;
        }
        Ok(())
    }
}

pub struct WritableHandleGuard {
    tracker: Arc<WritableHandleTracker>,
}

impl Drop for WritableHandleGuard {
    fn drop(&mut self) {
        let mut c = self.tracker.count.lock().unwrap();
        *c = c.saturating_sub(1);
        if *c == 0 {
            self.tracker.drained.notify_all();
        }
    }
}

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

/// Portable Direct-I/O flag mask for `TarFsView::open_file_with_flags`.
/// If requested by the caller/user, direct unbuffered I/O is enforced on upper files.
/// Otherwise, upper regular files remain buffered by the host OS buffer cache.
pub const VFS_O_DIRECT: i32 = 0x0004_0000;

/// File handle representing an open regular file in a `TarFsView`.
/// - Staged upper files hold an open `fs::File` with I/O passing through directly to the underlying filesystem,
///   honoring requested open flags (e.g. `O_DIRECT`, `O_SYNC`).
/// - Lower-layer files hold the `LayerEntry` and `LayerHandleGuard` lease pinning the backing tar layer.
pub struct VfsFileHandle {
    pub path: String,
    pub flags: i32,
    pub upper_file: Option<fs::File>,
    pub lower_entry: Option<LayerEntry>,
    pub lower_lease: Option<LayerHandleGuard>,
    pub(crate) _writable_guard: Option<WritableHandleGuard>,
}

impl VfsFileHandle {
    pub fn is_direct_io(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            (self.flags & (libc::O_DIRECT | VFS_O_DIRECT)) != 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            (self.flags & VFS_O_DIRECT) != 0
        }
    }

    pub fn read(&self, view: &TarFsView, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if let Some(ref f) = self.upper_file {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                let n = f.read_at(buf, offset)?;
                Ok(n)
            }
            #[cfg(not(unix))]
            {
                let mut f_clone = f.try_clone()?;
                f_clone.seek(SeekFrom::Start(offset))?;
                let n = f_clone.read(buf)?;
                Ok(n)
            }
        } else if let Some(ref entry) = self.lower_entry {
            let n = buf.len().min(entry.size.saturating_sub(offset) as usize);
            if n == 0 {
                return Ok(0);
            }
            let data = view.tar_reader.read_at(entry, offset, n)?;
            buf[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        } else {
            Ok(0)
        }
    }

    pub fn write(&mut self, view: &TarFsView, offset: u64, data: &[u8]) -> Result<usize> {
        if let Some(ref f) = self.upper_file {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                f.write_all_at(data, offset)?;
            }
            #[cfg(not(unix))]
            {
                let mut f_clone = f.try_clone()?;
                f_clone.seek(SeekFrom::Start(offset))?;
                f_clone.write_all(data)?;
            }
            let mut guard = view.inner.lock().unwrap();
            let now = Utc::now().timestamp();
            if let Some(DirtyEntry::StagedFile { mtime_sec, .. }) = guard.wal.dirty.get_mut(&self.path) {
                *mtime_sec = now;
            }
            Ok(data.len())
        } else {
            Err(anyhow!("Cannot write to read-only lower file handle; file must be opened with write flags"))
        }
    }

    pub fn sync(&self) -> Result<()> {
        if let Some(ref f) = self.upper_file {
            f.sync_all()?;
        }
        Ok(())
    }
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
            self.machine_id.lock().unwrap().clone(),
            self.session_id.lock().unwrap().clone(),
        )
    }

    /// Retrieve the bound session liveness lock, if any.
    pub fn session_lock(&self) -> Option<Arc<crate::provider::ProcessLock>> {
        self.session_lock.lock().unwrap().clone()
    }

    /// Set the bound client identity for this view.
    pub fn set_client_identity(&self, machine_id: &str, session_id: &str) {
        *self.machine_id.lock().unwrap() = Some(machine_id.to_string());
        *self.session_id.lock().unwrap() = Some(session_id.to_string());
    }

    /// Set the bound client identity and session liveness lock for this view.
    pub fn set_client_identity_and_lock(
        &self,
        machine_id: &str,
        session_id: &str,
        session_lock: Option<Arc<crate::provider::ProcessLock>>,
    ) {
        *self.machine_id.lock().unwrap() = Some(machine_id.to_string());
        *self.session_id.lock().unwrap() = Some(session_id.to_string());
        *self.session_lock.lock().unwrap() = session_lock;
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
        self.sibling_tips.lock().unwrap().clone()
    }

    /// Record active sibling DAG tips discovered for this view.
    pub fn set_sibling_tips(&self, tips: Vec<String>) {
        *self.sibling_tips.lock().unwrap() = tips;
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
        *self.remote_provider.lock().unwrap() = Some(provider.clone());
        self.tar_reader.set_range_reader(Some(provider));
    }

    /// Retrieve the configured remote storage provider, if any.
    pub fn remote_provider(&self) -> Option<Arc<dyn crate::provider::RemoteStorageProvider>> {
        self.remote_provider.lock().unwrap().clone()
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
        if let Ok(mut cache) = self.attr_cache.lock() {
            cache.pop(path);
        }
    }

    pub(crate) fn clear_attr_cache(&self) {
        if let Ok(mut cache) = self.attr_cache.lock() {
            cache.clear();
        }
    }

    pub fn head_layer_id(&self) -> Option<String> {
        self.inner.lock().unwrap().head.head_layer_id.clone()
    }

    pub(crate) fn reload_committed_head(&self, new_head: ViewHead) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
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
        self.inner.lock().unwrap().wal.dirty.len()
    }

    pub fn try_dirty_count(&self) -> Option<usize> {
        self.inner.try_lock().ok().map(|g| g.wal.dirty.len())
    }

    pub fn try_conflict_count(&self) -> Option<usize> {
        self.inner.try_lock().ok().map(|g| g.wal.conflicts.len())
    }

    pub fn conflicts(&self) -> Vec<MergeConflict> {
        let guard = self.inner.lock().unwrap();
        let mut list: Vec<MergeConflict> = guard.wal.conflicts.values().cloned().collect();
        list.sort_by(|a, b| a.path.cmp(&b.path));
        list
    }

    pub fn dirty_entries(&self) -> HashMap<String, DirtyEntry> {
        self.inner.lock().unwrap().wal.dirty.clone()
    }

    // =========================================================================
    // Virtual `.tarfs/` Control & Merging Namespace Synthesis
    // =========================================================================

    pub(crate) fn synthesize_virtual_bytes(&self, guard: &ViewInner, rel: &str) -> Option<Vec<u8>> {
        if rel == ".tarfs/status.json" {
            let status = serde_json::json!({
                "view_name": self.view_name,
                "head_layer_id": guard.head.head_layer_id,
                "dirty_count": guard.wal.dirty.len(),
                "conflict_count": guard.wal.conflicts.len(),
                "pending_merge_source": guard.wal.pending_merge_source_view,
                "pending_merge_parent": guard.wal.pending_merge_parent,
            });
            return Some(serde_json::to_vec_pretty(&status).unwrap_or_default());
        }
        if rel == ".tarfs/ctl" {
            return Some(
                b"TarFS Control Node. Write commands: snapshot[:msg] | backup[:dest] | resolve:<path>:<local|incoming|both>\n"
                    .to_vec(),
            );
        }
        if rel == ".tarfs/merge/conflicts.json" {
            let mut conflicts: Vec<&MergeConflict> = guard.wal.conflicts.values().collect();
            conflicts.sort_by(|a, b| a.path.cmp(&b.path));
            return Some(serde_json::to_vec_pretty(&conflicts).unwrap_or_default());
        }
        if let Some(sub) = rel.strip_prefix(".tarfs/merge/incoming/") {
            let conflict = guard.wal.conflicts.get(sub)?;
            let entry = conflict.incoming_entry.as_ref()?;
            return self.tar_reader.read_full_file(entry).ok();
        }
        if let Some(sub) = rel.strip_prefix(".tarfs/merge/base/") {
            let conflict = guard.wal.conflicts.get(sub)?;
            let entry = conflict.base_entry.as_ref()?;
            return self.tar_reader.read_full_file(entry).ok();
        }
        if let Some(sub) = rel.strip_prefix(".tarfs/merge/local/") {
            if !guard.wal.conflicts.contains_key(sub) {
                return None;
            }
            return self.read_working_file_unlocked(guard, sub, 0, usize::MAX).ok();
        }
        None
    }

    // =========================================================================
    // Core POSIX VFS Operations (Getattr / Readdir / Read / Write / Unlink / Rename)
    // =========================================================================

    pub fn getattr(&self, path: &str) -> Result<VfsAttr> {
        let rel = normalize_rel_path(path);
        let guard = self.inner.lock().unwrap();

        if rel.is_empty() {
            return Ok(VfsAttr {
                path: "".to_string(),
                name: "".to_string(),
                kind: EntryKind::Directory,
                size: 0,
                mode: 0o755,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                status: FileSyncStatus::Clean,
                blob_layer_id: guard.head.head_layer_id.clone(),
            });
        }
        validate_rel_path(&rel)?;

        if rel == ".tarfs"
            || rel == ".tarfs/merge"
            || rel == ".tarfs/merge/incoming"
            || rel == ".tarfs/merge/base"
            || rel == ".tarfs/merge/local"
        {
            let (_, name) = split_parent_name(&rel);
            return Ok(VfsAttr {
                path: rel,
                name,
                kind: EntryKind::Directory,
                size: 0,
                mode: 0o755,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                status: FileSyncStatus::VirtualControl,
                blob_layer_id: None,
            });
        }

        if let Some(bytes) = self.synthesize_virtual_bytes(&guard, &rel) {
            let (_, name) = split_parent_name(&rel);
            return Ok(VfsAttr {
                path: rel,
                name,
                kind: EntryKind::File,
                size: bytes.len() as u64,
                mode: 0o644,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                status: FileSyncStatus::VirtualControl,
                blob_layer_id: None,
            });
        }

        for prefix in [
            ".tarfs/merge/incoming/",
            ".tarfs/merge/base/",
            ".tarfs/merge/local/",
        ] {
            if let Some(sub_dir) = rel.strip_prefix(prefix) {
                let sub_prefix = format!("{sub_dir}/");
                if guard
                    .wal
                    .conflicts
                    .keys()
                    .any(|k| k.starts_with(&sub_prefix))
                {
                    let (_, name) = split_parent_name(&rel);
                    return Ok(VfsAttr {
                        path: rel,
                        name,
                        kind: EntryKind::Directory,
                        size: 0,
                        mode: 0o755,
                        uid: 501,
                        gid: 20,
                        mtime_sec: 1700000000,
                        status: FileSyncStatus::VirtualControl,
                        blob_layer_id: None,
                    });
                }
            }
        }

        self.getattr_unlocked(&guard, &rel)
    }

    /// Return the expected BLAKE3 hex digest for a regular VFS file without reading `.tar` chunks.
    ///
    /// - Clean/metadata-only files return `LayerEntry.blake3_hex` from `composite.db` / WAL.
    /// - Locally staged CoW files hash the local staging file in `upper/` using 64 KiB streaming.
    pub fn file_blake3_hex(&self, path: &str) -> Result<Option<String>> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Ok(None);
        }
        validate_rel_path(&rel)?;

        enum TargetHashSource {
            Known(String),
            LocalFile(PathBuf),
            None,
        }

        let source = {
            let guard = self.inner.lock().unwrap();
            let resolved_dirty = if let Some(d) = guard.wal.dirty.get(&rel) {
                Some((d, None))
            } else if let Some(ref frozen) = guard.frozen_overlay {
                frozen.dirty.get(&rel).map(|d| (d, Some(frozen.frozen_dir.as_path())))
            } else {
                None
            };

            if let Some((dirty, frozen_dir_opt)) = resolved_dirty {
                match dirty {
                    DirtyEntry::StagedFile {
                        staging_file_name, ..
                    } => {
                        let staging_path = match frozen_dir_opt {
                            Some(dir) => dir.join(staging_file_name),
                            None => self.upper_file_path(staging_file_name),
                        };
                        TargetHashSource::LocalFile(staging_path)
                    }
                    DirtyEntry::MetadataOnlyFile { entry } => {
                        if entry.blake3_hex.is_empty() {
                            TargetHashSource::None
                        } else {
                            TargetHashSource::Known(entry.blake3_hex.clone())
                        }
                    }
                    DirtyEntry::Whiteout { .. }
                    | DirtyEntry::Directory { .. }
                    | DirtyEntry::Symlink { .. } => TargetHashSource::None,
                }
            } else if let Some(entry) = guard.composite.get_entry(&rel)? {
                if entry.kind == EntryKind::File && !entry.blake3_hex.is_empty() {
                    TargetHashSource::Known(entry.blake3_hex)
                } else {
                    TargetHashSource::None
                }
            } else {
                TargetHashSource::None
            }
        };

        match source {
            TargetHashSource::Known(hex) => Ok(Some(hex)),
            TargetHashSource::None => Ok(None),
            TargetHashSource::LocalFile(staging_path) => {
                if !staging_path.exists() {
                    return Ok(None);
                }
                let mut f = fs::File::open(&staging_path)?;
                let mut hasher = blake3::Hasher::new();
                let mut buf = [0u8; 64 * 1024];
                loop {
                    use std::io::Read;
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                Ok(Some(hasher.finalize().to_hex().to_string()))
            }
        }
    }

    pub(crate) fn getattr_unlocked(&self, guard: &ViewInner, rel: &str) -> Result<VfsAttr> {
        let (_, name) = split_parent_name(rel);
        let is_conflicted = guard.wal.conflicts.contains_key(rel);

        let resolved_dirty = if let Some(d) = guard.wal.dirty.get(rel) {
            Some((d, None))
        } else if let Some(ref frozen) = guard.frozen_overlay {
            frozen.dirty.get(rel).map(|d| (d, Some(frozen.frozen_dir.as_path())))
        } else {
            None
        };

        if let Some((dirty, frozen_dir_opt)) = resolved_dirty {
            match dirty {
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted (whiteout)"));
                }
                DirtyEntry::StagedFile {
                    staging_file_name,
                    mode,
                    uid,
                    gid,
                    mtime_sec,
                    origin_existed,
                    ..
                } => {
                    let staging_path = match frozen_dir_opt {
                        Some(dir) => dir.join(staging_file_name),
                        None => self.upper_file_path(staging_file_name),
                    };
                    let meta = fs::metadata(&staging_path)?;
                    let status = if is_conflicted {
                        FileSyncStatus::Conflict
                    } else if *origin_existed {
                        FileSyncStatus::DirtyModified
                    } else {
                        FileSyncStatus::DirtyAdded
                    };
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: EntryKind::File,
                        size: meta.len(),
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        status,
                        blob_layer_id: None,
                    });
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    let status = if is_conflicted {
                        FileSyncStatus::Conflict
                    } else {
                        FileSyncStatus::DirtyMetadata
                    };
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: entry.kind,
                        size: entry.size,
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime_sec: entry.mtime_sec,
                        status,
                        blob_layer_id: Some(entry.blob_layer_id.clone()),
                    });
                }
                DirtyEntry::Directory {
                    mode,
                    uid,
                    gid,
                    mtime_sec,
                    ..
                } => {
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: EntryKind::Directory,
                        size: 0,
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        status: FileSyncStatus::DirtyAdded,
                        blob_layer_id: None,
                    });
                }
                DirtyEntry::Symlink {
                    target,
                    uid,
                    gid,
                    mtime_sec,
                    ..
                } => {
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: EntryKind::Symlink,
                        size: target.len() as u64,
                        mode: 0o777,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        status: FileSyncStatus::DirtyAdded,
                        blob_layer_id: None,
                    });
                }
            }
        }

        if let Some(anc) = Self::is_ancestor_whited_out(&guard, rel) {
            return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
        }

        if !is_conflicted {
            if let Ok(mut cache) = self.attr_cache.lock() {
                if let Some(attr) = cache.get(rel) {
                    return Ok(attr.clone());
                }
            }
        }

        if let Some(entry) = guard.composite.get_entry(rel)? {
            let status = if is_conflicted {
                FileSyncStatus::Conflict
            } else {
                FileSyncStatus::Clean
            };
            let attr = VfsAttr {
                path: rel.to_string(),
                name,
                kind: entry.kind,
                size: entry.size,
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
                mtime_sec: entry.mtime_sec,
                status,
                blob_layer_id: Some(entry.blob_layer_id),
            };
            if !is_conflicted {
                if let Ok(mut cache) = self.attr_cache.lock() {
                    cache.put(rel.to_string(), attr.clone());
                }
            }
            return Ok(attr);
        }

        Err(anyhow!("ENOENT: Path '{rel}' not found"))
    }

    pub fn readdir(&self, dir_path: &str) -> Result<Vec<VfsAttr>> {
        let rel_dir = normalize_rel_path(dir_path);
        let guard = self.inner.lock().unwrap();

        if rel_dir == ".tarfs" {
            return Ok(vec![
                self.getattr_virtual_item(
                    "status.json",
                    ".tarfs/status.json",
                    EntryKind::File,
                    128,
                ),
                self.getattr_virtual_item("ctl", ".tarfs/ctl", EntryKind::File, 64),
                self.getattr_virtual_item("merge", ".tarfs/merge", EntryKind::Directory, 0),
            ]);
        }
        if rel_dir == ".tarfs/merge" {
            return Ok(vec![
                self.getattr_virtual_item(
                    "conflicts.json",
                    ".tarfs/merge/conflicts.json",
                    EntryKind::File,
                    128,
                ),
                self.getattr_virtual_item(
                    "incoming",
                    ".tarfs/merge/incoming",
                    EntryKind::Directory,
                    0,
                ),
                self.getattr_virtual_item("base", ".tarfs/merge/base", EntryKind::Directory, 0),
                self.getattr_virtual_item("local", ".tarfs/merge/local", EntryKind::Directory, 0),
            ]);
        }
        for root_prefix in [
            ".tarfs/merge/incoming",
            ".tarfs/merge/base",
            ".tarfs/merge/local",
        ] {
            if rel_dir == root_prefix || rel_dir.starts_with(&format!("{root_prefix}/")) {
                let sub_dir = rel_dir
                    .strip_prefix(root_prefix)
                    .unwrap_or("")
                    .trim_matches('/');
                let mut child_names = BTreeSet::new();
                let mut out = Vec::new();
                for conflict_path in guard.wal.conflicts.keys() {
                    let rem = if sub_dir.is_empty() {
                        Some(conflict_path.as_str())
                    } else {
                        conflict_path.strip_prefix(&format!("{sub_dir}/"))
                    };
                    if let Some(rem_str) = rem {
                        let first_seg = rem_str.split('/').next().unwrap_or("");
                        if !first_seg.is_empty() && child_names.insert(first_seg.to_string()) {
                            let child_full = format!("{rel_dir}/{first_seg}");
                            let is_dir = rem_str.contains('/');
                            let kind = if is_dir {
                                EntryKind::Directory
                            } else {
                                EntryKind::File
                            };
                            out.push(self.getattr_virtual_item(first_seg, &child_full, kind, 0));
                        }
                    }
                }
                return Ok(out);
            }
        }

        if !rel_dir.is_empty() {
            let dir_attr = self.getattr_unlocked(&guard, &rel_dir)?;
            if dir_attr.kind != EntryKind::Directory {
                return Err(anyhow!("ENOTDIR: Path '{rel_dir}' is not a directory"));
            }
        }

        // Single SQL query for all children, eliminating the N+1 query loop
        let mut entries_by_name: BTreeMap<String, VfsAttr> = BTreeMap::new();

        for entry in guard.composite.list_children(&rel_dir)? {
            let (_, name) = split_parent_name(&entry.path);
            let is_conflicted = guard.wal.conflicts.contains_key(&entry.path);
            let status = if is_conflicted {
                FileSyncStatus::Conflict
            } else {
                FileSyncStatus::Clean
            };
            entries_by_name.insert(
                name.clone(),
                VfsAttr {
                    path: entry.path.clone(),
                    name,
                    kind: entry.kind,
                    size: entry.size,
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    mtime_sec: entry.mtime_sec,
                    status,
                    blob_layer_id: Some(entry.blob_layer_id),
                },
            );
        }

        // Overlay frozen upper_gen1 changes (middle layer) before active dirty WAL changes
        if let Some(ref frozen) = guard.frozen_overlay {
            for (frozen_path, frozen_entry) in &frozen.dirty {
                let (parent, name) = split_parent_name(frozen_path);
                if parent == rel_dir {
                    if matches!(frozen_entry, DirtyEntry::Whiteout { .. }) {
                        entries_by_name.remove(&name);
                    } else if !guard.wal.dirty.contains_key(frozen_path) {
                        if let Ok(attr) = self.getattr_unlocked(&guard, frozen_path) {
                            entries_by_name.insert(name, attr);
                        }
                    }
                }
            }
        }

        // Overlay dirty WAL changes for this directory
        for (dirty_path, dirty_entry) in &guard.wal.dirty {
            let (parent, name) = split_parent_name(dirty_path);
            if parent == rel_dir {
                if matches!(dirty_entry, DirtyEntry::Whiteout { .. }) {
                    entries_by_name.remove(&name);
                } else if let Ok(attr) = self.getattr_unlocked(&guard, dirty_path) {
                    entries_by_name.insert(name, attr);
                }
            }
        }

        let results: Vec<VfsAttr> = entries_by_name.into_values().collect();
        // Warm the LRU attribute cache only for clean, non-dirty entries (matching getattr_unlocked)
        if let Ok(mut cache) = self.attr_cache.lock() {
            for attr in &results {
                let in_frozen = guard
                    .frozen_overlay
                    .as_ref()
                    .is_some_and(|f| f.dirty.contains_key(&attr.path));
                if attr.status == FileSyncStatus::Clean
                    && !guard.wal.dirty.contains_key(&attr.path)
                    && !in_frozen
                {
                    cache.put(attr.path.clone(), attr.clone());
                }
            }
        }
        Ok(results)
    }

    fn getattr_virtual_item(&self, name: &str, path: &str, kind: EntryKind, size: u64) -> VfsAttr {
        VfsAttr {
            path: path.to_string(),
            name: name.to_string(),
            kind,
            size,
            mode: if kind == EntryKind::Directory {
                0o755
            } else {
                0o644
            },
            uid: 501,
            gid: 20,
            mtime_sec: 1700000000,
            status: FileSyncStatus::VirtualControl,
            blob_layer_id: None,
        }
    }

    pub fn read(&self, path: &str, offset: u64, size: usize) -> Result<Vec<u8>> {
        let rel = normalize_rel_path(path);
        validate_rel_path(&rel)?;
        let guard = self.inner.lock().unwrap();

        if let Some(virt_bytes) = self.synthesize_virtual_bytes(&guard, &rel) {
            if offset >= virt_bytes.len() as u64 {
                return Ok(Vec::new());
            }
            let start = offset as usize;
            let end = (start + size).min(virt_bytes.len());
            return Ok(virt_bytes[start..end].to_vec());
        }

        self.read_working_file_unlocked(&guard, &rel, offset, size)
    }

    pub(crate) fn read_working_file_unlocked(
        &self,
        guard: &ViewInner,
        rel: &str,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        let resolved_dirty = if let Some(d) = guard.wal.dirty.get(rel) {
            Some((d, None))
        } else if let Some(ref frozen) = guard.frozen_overlay {
            frozen.dirty.get(rel).map(|d| (d, Some(frozen.frozen_dir.as_path())))
        } else {
            None
        };

        if let Some((dirty, frozen_dir_opt)) = resolved_dirty {
            match dirty {
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: '{rel}' is deleted"));
                }
                DirtyEntry::StagedFile {
                    staging_file_name, ..
                } => {
                    let staging_path = match frozen_dir_opt {
                        Some(dir) => dir.join(staging_file_name),
                        None => self.upper_file_path(staging_file_name),
                    };
                    let mut f = tarfs_tar::open_data_file(&staging_path)?;
                    let file_len = f.metadata()?.len();
                    if offset >= file_len || size == 0 {
                        return Ok(Vec::new());
                    }
                    let to_read = size.min((file_len - offset) as usize);
                    f.seek(SeekFrom::Start(offset))?;
                    let mut buf = vec![0u8; to_read];
                    f.read_exact(&mut buf)?;
                    return Ok(buf);
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    let read_len = size.min(entry.size.saturating_sub(offset) as usize);
                    return self.tar_reader.read_at(entry, offset, read_len);
                }
                _ => return Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
            }
        }

        if let Some(anc) = Self::is_ancestor_whited_out(&guard, rel) {
            return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
        }

        if let Some(entry) = guard.composite.get_entry(rel)? {
            let read_len = size.min(entry.size.saturating_sub(offset) as usize);
            return self.tar_reader.read_at(&entry, offset, read_len);
        }

        Err(anyhow!("ENOENT: '{rel}' not found"))
    }

    /// Access the underlying layer cache, if configured.
    pub fn layer_cache(&self) -> Option<&Arc<LayerCache>> {
        self.tar_reader.layer_cache()
    }

    /// Access the underlying `IndexedTarReader`.
    pub fn tar_reader(&self) -> &Arc<IndexedTarReader> {
        &self.tar_reader
    }

    /// Open a regular file in the view and return its resolved `LayerEntry` (if lower-layer backed)
    /// together with an open-handle lease guard on its backing layer.
    pub fn open_file_entry(
        &self,
        path: &str,
    ) -> Result<(Option<LayerEntry>, Option<LayerHandleGuard>)> {
        let rel = normalize_rel_path(path);
        validate_rel_path(&rel)?;
        let guard = self.inner.lock().unwrap();

        let resolved_dirty = guard
            .wal
            .dirty
            .get(&rel)
            .or_else(|| guard.frozen_overlay.as_ref().and_then(|f| f.dirty.get(&rel)));

        if let Some(dirty) = resolved_dirty {
            match dirty {
                DirtyEntry::Whiteout { .. } => Err(anyhow!("ENOENT: '{rel}' is deleted")),
                DirtyEntry::StagedFile { .. } => Ok((None, None)),
                DirtyEntry::MetadataOnlyFile { entry } => {
                    let lease = self.tar_reader.open_handle(entry)?;
                    Ok((Some(entry.clone()), lease))
                }
                _ => Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
            }
        } else {
            if let Some(anc) = Self::is_ancestor_whited_out(&guard, &rel) {
                return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
            }
            if let Some(entry) = guard.composite.get_entry(&rel)? {
                if entry.kind != EntryKind::File {
                    return Err(anyhow!("EISDIR: '{rel}' is not a regular file"));
                }
                let lease = self.tar_reader.open_handle(&entry)?;
                Ok((Some(entry), lease))
            } else {
                Err(anyhow!("ENOENT: '{rel}' not found"))
            }
        }
    }

    /// Open a regular file in the view and acquire an open-handle lease on its backing layer.
    /// Returns `Ok(None)` if the file is staged in upper (not backed by a vault layer),
    /// or `Ok(Some(guard))` holding a lease on the layer in `LayerCache`.
    pub fn open_file(&self, path: &str) -> Result<Option<LayerHandleGuard>> {
        self.open_file_entry(path).map(|(_, lease)| lease)
    }

    /// Open a regular file in the view honoring requested open flags (e.g. `O_RDONLY`, `O_WRONLY`, `O_RDWR`,
    /// `O_DIRECT` / `VFS_O_DIRECT`, `O_SYNC`).
    /// - For upper regular files: user I/O passes through to the host filesystem. Regular files remain
    ///   buffered by the host OS buffer cache by default, unless the user explicitly requested Direct-I/O.
    /// - For lower files: the underlying tar ball archive layer is read with unbuffered Direct-I/O
    ///   (preventing OS cache pollution), and an open-handle lease is held on the layer.
    ///   Opening with write flags automatically triggers full-file copy-up to `upper/`.
    pub fn open_file_with_flags(&self, path: &str, flags: i32) -> Result<VfsFileHandle> {
        let rel = normalize_rel_path(path);
        validate_rel_path(&rel)?;

        let is_write = (flags & libc::O_ACCMODE) == libc::O_WRONLY || (flags & libc::O_ACCMODE) == libc::O_RDWR;
        let is_direct = {
            #[cfg(target_os = "linux")]
            {
                (flags & (libc::O_DIRECT | VFS_O_DIRECT)) != 0
            }
            #[cfg(not(target_os = "linux"))]
            {
                (flags & VFS_O_DIRECT) != 0
            }
        };

        if is_write {
            self.write(&rel, 0, &[])?;
        }

        let guard = self.inner.lock().unwrap();
        if let Some(dirty) = guard.wal.dirty.get(&rel) {
            match dirty {
                DirtyEntry::Whiteout { .. } => Err(anyhow!("ENOENT: '{rel}' is deleted")),
                DirtyEntry::StagedFile { staging_file_name, .. } => {
                    let mut opts = fs::OpenOptions::new();
                    opts.read((flags & libc::O_ACCMODE) != libc::O_WRONLY);
                    opts.write((flags & libc::O_ACCMODE) != libc::O_RDONLY);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let f = opts.open(self.upper_file_path(staging_file_name))?;
                    if is_direct {
                        tarfs_tar::set_direct_io(&f)?;
                    }
                    let writable_guard = if is_write {
                        Some(self.writable_tracker.acquire())
                    } else {
                        None
                    };
                    Ok(VfsFileHandle {
                        path: rel,
                        flags,
                        upper_file: Some(f),
                        lower_entry: None,
                        lower_lease: None,
                        _writable_guard: writable_guard,
                    })
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    if is_write {
                        drop(guard);
                        self.write(&rel, 0, &[])?;
                        return self.open_file_with_flags(&rel, flags);
                    }
                    let lease = self.tar_reader.open_handle(entry)?;
                    Ok(VfsFileHandle {
                        path: rel,
                        flags,
                        upper_file: None,
                        lower_entry: Some(entry.clone()),
                        lower_lease: lease,
                        _writable_guard: None,
                    })
                }
                _ => Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
            }
        } else {
            if let Some(ref frozen) = guard.frozen_overlay {
                if let Some(frozen_entry) = frozen.dirty.get(&rel) {
                    match frozen_entry {
                        DirtyEntry::Whiteout { .. } => {
                            return Err(anyhow!("ENOENT: '{rel}' is deleted"));
                        }
                        DirtyEntry::StagedFile { staging_file_name, .. } => {
                            let mut opts = fs::OpenOptions::new();
                            opts.read(true);
                            opts.write(false);
                            let f = opts.open(frozen.frozen_dir.join(staging_file_name))?;
                            return Ok(VfsFileHandle {
                                path: rel,
                                flags,
                                upper_file: Some(f),
                                lower_entry: None,
                                lower_lease: None,
                                _writable_guard: None,
                            });
                        }
                        DirtyEntry::MetadataOnlyFile { entry } => {
                            let lease = self.tar_reader.open_handle(entry)?;
                            return Ok(VfsFileHandle {
                                path: rel,
                                flags,
                                upper_file: None,
                                lower_entry: Some(entry.clone()),
                                lower_lease: lease,
                                _writable_guard: None,
                            });
                        }
                        _ => return Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
                    }
                }
            }
        if let Some(anc) = Self::is_ancestor_whited_out(&guard, &rel) {
            return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
        }
            if let Some(entry) = guard.composite.get_entry(&rel)? {
                if entry.kind != EntryKind::File {
                    return Err(anyhow!("EISDIR: '{rel}' is not a regular file"));
                }
                if is_write {
                    drop(guard);
                    self.write(&rel, 0, &[])?;
                    return self.open_file_with_flags(&rel, flags);
                }
                let lease = self.tar_reader.open_handle(&entry)?;
                Ok(VfsFileHandle {
                    path: rel,
                    flags,
                    upper_file: None,
                    lower_entry: Some(entry),
                    lower_lease: lease,
                    _writable_guard: None,
                })
            } else {
                Err(anyhow!("ENOENT: '{rel}' not found"))
            }
        }
    }

    pub fn mkdir(&self, path: &str, mode: u32) -> Result<VfsAttr> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("Cannot mkdir on root or .tarfs virtual namespace"));
        }
        validate_rel_path(&rel)?;
        let mut guard = self.inner.lock().unwrap();
        if self.getattr_unlocked(&guard, &rel).is_ok() {
            return Err(anyhow!("EEXIST: File exists: {:?}", rel));
        }
        let now = Utc::now().timestamp();
        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;
        guard.wal.dirty.insert(
            rel.clone(),
            DirtyEntry::Directory {
                path: rel.clone(),
                mode,
                uid: 501,
                gid: 20,
                mtime_sec: now,
                xattrs: HashMap::new(),
            },
        );
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        self.getattr_unlocked(&guard, &rel)
    }

    pub fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<usize> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs/ctl" {
            let cmd = String::from_utf8_lossy(data).trim().to_string();
            self.execute_control_action(&cmd)?;
            return Ok(data.len());
        }
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: .tarfs virtual directory is read-only"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();

        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        let staging_file_name = match guard.wal.dirty.get_mut(&rel) {
            Some(DirtyEntry::StagedFile {
                staging_file_name,
                mtime_sec,
                ..
            }) => {
                *mtime_sec = now;
                staging_file_name.clone()
            }
            Some(DirtyEntry::MetadataOnlyFile { entry }) => {
                let plain = self.tar_reader.read_full_file(entry)?;
                let staging_name = format!("{}.cow", Uuid::new_v4());
                let mut cow_file = tarfs_tar::create_new_data_file(&self.upper_file_path(&staging_name))?;
                cow_file.write_all(&plain)?;
                let mode = entry.mode;
                let uid = entry.uid;
                let gid = entry.gid;
                let xattrs = entry.xattrs.clone();
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::StagedFile {
                        path: rel.clone(),
                        staging_file_name: staging_name.clone(),
                        mode,
                        uid,
                        gid,
                        mtime_sec: now,
                        origin_existed: true,
                        xattrs,
                    },
                );
                staging_name
            }
            _ => {
                if let Some(lower_entry) = guard.composite.get_entry(&rel)? {
                    if lower_entry.kind != EntryKind::File {
                        return Err(anyhow!("EISDIR: '{rel}' is not a regular file"));
                    }
                    let plain = self.tar_reader.read_full_file(&lower_entry)?;
                    let staging_name = format!("{}.cow", Uuid::new_v4());
                    let mut cow_file = tarfs_tar::create_new_data_file(&self.upper_file_path(&staging_name))?;
                    cow_file.write_all(&plain)?;
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::StagedFile {
                            path: rel.clone(),
                            staging_file_name: staging_name.clone(),
                            mode: lower_entry.mode,
                            uid: lower_entry.uid,
                            gid: lower_entry.gid,
                            mtime_sec: now,
                            origin_existed: true,
                            xattrs: lower_entry.xattrs,
                        },
                    );
                    staging_name
                } else {
                    let staging_name = format!("{}.cow", Uuid::new_v4());
                    let _ = tarfs_tar::create_new_data_file(&self.upper_file_path(&staging_name))?;
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::StagedFile {
                            path: rel.clone(),
                            staging_file_name: staging_name.clone(),
                            mode: 0o644,
                            uid: 501,
                            gid: 20,
                            mtime_sec: now,
                            origin_existed: false,
                            xattrs: HashMap::new(),
                        },
                    );
                    staging_name
                }
            }
        };

        let mut f = tarfs_tar::open_data_file_for_write(&self.upper_file_path(&staging_file_name))?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        f.flush()?;

        self.save_wal(&guard.wal)?;
        self.invalidate_attr_cache(&rel);
        Ok(data.len())
    }

    pub fn write_full_file(&self, path: &str, data: &[u8]) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: .tarfs virtual directory is read-only"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();
        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;

        let staging_file_name = match guard.wal.dirty.get_mut(&rel) {
            Some(DirtyEntry::StagedFile {
                staging_file_name,
                mtime_sec,
                ..
            }) => {
                *mtime_sec = now;
                staging_file_name.clone()
            }
            _ => {
                let staging_name = format!("{}.cow", Uuid::new_v4());
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::StagedFile {
                        path: rel.clone(),
                        staging_file_name: staging_name.clone(),
                        mode: 0o644,
                        uid: 501,
                        gid: 20,
                        mtime_sec: now,
                        origin_existed: false,
                        xattrs: HashMap::new(),
                    },
                );
                staging_name
            }
        };

        let mut f = tarfs_tar::open_data_file_for_write(&self.upper_file_path(&staging_file_name))?;
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(data)?;
        f.flush()?;

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    /// Ingest a batch of files directly from disk into VFS CoW upper storage,
    /// streaming in bounded buffers and atomically committing a single WAL update.
    pub fn ingest_files_from_disk(&self, items: &[(&str, &std::path::Path)]) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();
        for (rel_path, src_disk_path) in items {
            let rel = normalize_rel_path(rel_path);
            if rel == ".tarfs" || rel.starts_with(".tarfs/") {
                continue;
            }
            validate_rel_path(&rel)?;
            self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;

            let src_meta = std::fs::metadata(src_disk_path).ok();
            #[cfg(unix)]
            let disk_mode = {
                use std::os::unix::fs::PermissionsExt;
                src_meta
                    .as_ref()
                    .map(|m| m.permissions().mode() & 0o7777)
                    .unwrap_or(0o644)
            };
            #[cfg(not(unix))]
            let disk_mode = 0o644u32;
            let disk_mtime = src_meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(now);

            let staging_file_name = match guard.wal.dirty.get_mut(&rel) {
                Some(DirtyEntry::StagedFile {
                    staging_file_name,
                    mode,
                    mtime_sec,
                    ..
                }) => {
                    *mode = disk_mode;
                    *mtime_sec = disk_mtime;
                    staging_file_name.clone()
                }
                _ => {
                    let staging_name = format!("{}.cow", Uuid::new_v4());
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::StagedFile {
                            path: rel.clone(),
                            staging_file_name: staging_name.clone(),
                            mode: disk_mode,
                            uid: 501,
                            gid: 20,
                            mtime_sec: disk_mtime,
                            origin_existed: false,
                            xattrs: HashMap::new(),
                        },
                    );
                    staging_name
                }
            };

            let dest_path = self.upper_file_path(&staging_file_name);
            let mut src = std::fs::File::open(src_disk_path)?;
            let mut dst = tarfs_tar::open_data_file_for_write(&dest_path)?;
            dst.set_len(0)?;
            std::io::copy(&mut src, &mut dst)?;
            dst.flush()?;
        }
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn truncate(&self, path: &str, new_len: u64) -> Result<()> {
        let rel = normalize_rel_path(path);
        self.write(&rel, 0, &[])?;
        let guard = self.inner.lock().unwrap();
        if let Some(DirtyEntry::StagedFile {
            staging_file_name, ..
        }) = guard.wal.dirty.get(&rel)
        {
            let f = tarfs_tar::open_data_file_for_write(&self.upper_file_path(staging_file_name))?;
            f.set_len(new_len)?;
        }
        Ok(())
    }

    fn ensure_parent_dirs_unlocked(
        &self,
        guard: &mut ViewInner,
        rel_path: &str,
        now: i64,
    ) -> Result<()> {
        let mut parts: Vec<&str> = rel_path.split('/').collect();
        parts.pop();
        let mut accum = String::new();
        for p in parts {
            if p.is_empty() {
                continue;
            }
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(p);
            let exists_in_lower = guard.composite.get_entry(&accum)?.is_some();
            let exists_in_upper = matches!(
                guard.wal.dirty.get(&accum),
                Some(DirtyEntry::Directory { .. })
            );
            if !exists_in_lower && !exists_in_upper {
                guard.wal.dirty.insert(
                    accum.clone(),
                    DirtyEntry::Directory {
                        path: accum.clone(),
                        mode: 0o755,
                        uid: 501,
                        gid: 20,
                        mtime_sec: now,
                        xattrs: HashMap::new(),
                    },
                );
            }
        }
        Ok(())
    }

    pub fn unlink(&self, path: &str) -> Result<()> {
        let rel = normalize_rel_path(path);

        if let Some(conflict_sub) = rel.strip_prefix(".tarfs/merge/incoming/") {
            validate_rel_path(conflict_sub)?;
            let mut guard = self.inner.lock().unwrap();
            if let Some(conflict) = guard.wal.conflicts.remove(conflict_sub) {
                let prev_dirty = guard.wal.dirty.get(conflict_sub).cloned();
                if prev_dirty.is_none() {
                    if let Some(ref loc) = conflict.local_entry {
                        guard.wal.dirty.insert(
                            conflict_sub.to_string(),
                            DirtyEntry::MetadataOnlyFile { entry: loc.clone() },
                        );
                    }
                }
                if let Err(e) = self.save_wal(&guard.wal) {
                    // Restore in-memory state on failed WAL write to avoid split-brain with disk WAL
                    guard.wal.conflicts.insert(conflict_sub.to_string(), conflict);
                    match prev_dirty {
                        Some(d) => guard.wal.dirty.insert(conflict_sub.to_string(), d),
                        None => guard.wal.dirty.remove(conflict_sub),
                    };
                    return Err(e);
                }
                self.invalidate_attr_cache(conflict_sub);
                return Ok(());
            } else {
                return Err(anyhow!("ENOENT: No active conflict for '{conflict_sub}'"));
            }
        }

        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: Cannot unlink virtual control files"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();

        let lower_entry = guard.composite.get_entry(&rel)?;
        let frozen_entry = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&rel).cloned());
        let frozen_exists = frozen_entry
            .as_ref()
            .is_some_and(|e| !matches!(e, DirtyEntry::Whiteout { .. }));
        let was_dirty = guard.wal.dirty.remove(&rel);

        let is_dir = match &was_dirty {
            Some(DirtyEntry::Directory { .. }) => true,
            Some(_) => false,
            None => match &frozen_entry {
                Some(DirtyEntry::Directory { .. }) => true,
                Some(_) => false,
                None => lower_entry.as_ref().map(|e| e.kind == EntryKind::Directory).unwrap_or(false),
            },
        };
        if is_dir {
            if let Some(w) = was_dirty {
                guard.wal.dirty.insert(rel.clone(), w);
            }
            return Err(anyhow!("EISDIR: Cannot unlink a directory, use rmdir: {:?}", rel));
        }

        let missing_in_frozen = matches!(frozen_entry, Some(DirtyEntry::Whiteout { .. }))
            || (frozen_entry.is_none() && lower_entry.is_none());
        if matches!(was_dirty, Some(DirtyEntry::Whiteout { .. }))
            || (was_dirty.is_none() && missing_in_frozen)
        {
            if let Some(w) = was_dirty {
                guard.wal.dirty.insert(rel.clone(), w);
            }
            return Err(anyhow!("ENOENT: Path '{rel}' not found"));
        }

        if let Some(DirtyEntry::StagedFile { staging_file_name, .. }) = was_dirty {
            let _ = fs::remove_file(self.upper_file_path(&staging_file_name));
        }

        if frozen_exists || (frozen_entry.is_none() && lower_entry.is_some()) {
            guard.wal.dirty.insert(
                rel.clone(),
                DirtyEntry::Whiteout {
                    path: rel,
                    mtime_sec: now,
                },
            );
        }
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn rmdir(&self, path: &str) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("Cannot rmdir root or .tarfs virtual namespace"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();

        let exists_in_dirty = guard.wal.dirty.get(&rel);
        let exists_in_frozen = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&rel));
        let exists_in_lower = guard.composite.get_entry(&rel)?;

        let is_dir = match exists_in_dirty {
            Some(DirtyEntry::Whiteout { .. }) => return Err(anyhow!("ENOENT: Path '{rel}' is deleted")),
            Some(DirtyEntry::Directory { .. }) => true,
            Some(_) => return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory")),
            None => match exists_in_frozen {
                Some(DirtyEntry::Whiteout { .. }) => return Err(anyhow!("ENOENT: Path '{rel}' is deleted")),
                Some(DirtyEntry::Directory { .. }) => true,
                Some(_) => return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory")),
                None => match exists_in_lower.as_ref() {
                    Some(entry) if entry.kind == EntryKind::Directory => true,
                    Some(_) => return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory")),
                    None => return Err(anyhow!("ENOENT: Path '{rel}' not found")),
                },
            },
        };
        if !is_dir {
            return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory"));
        }

        let mut child_names = BTreeSet::new();
        for entry in guard.composite.list_children(&rel)? {
            let (_, name) = split_parent_name(&entry.path);
            child_names.insert(name);
        }
        if let Some(ref frozen) = guard.frozen_overlay {
            for (frozen_path, frozen_entry) in &frozen.dirty {
                let (parent, name) = split_parent_name(frozen_path);
                if parent == rel {
                    if matches!(frozen_entry, DirtyEntry::Whiteout { .. }) {
                        child_names.remove(&name);
                    } else {
                        child_names.insert(name);
                    }
                }
            }
        }
        for (dirty_path, dirty_entry) in &guard.wal.dirty {
            let (parent, name) = split_parent_name(dirty_path);
            if parent == rel {
                if matches!(dirty_entry, DirtyEntry::Whiteout { .. }) {
                    child_names.remove(&name);
                } else {
                    child_names.insert(name);
                }
            }
        }
        if !child_names.is_empty() {
            return Err(anyhow!("ENOTEMPTY: Directory '{rel}' is not empty"));
        }

        let existed_below = exists_in_frozen
            .is_some_and(|e| !matches!(e, DirtyEntry::Whiteout { .. }))
            || (exists_in_frozen.is_none() && exists_in_lower.is_some());
        guard.wal.dirty.remove(&rel);
        if existed_below {
            guard.wal.dirty.insert(
                rel.clone(),
                DirtyEntry::Whiteout {
                    path: rel,
                    mtime_sec: now,
                },
            );
        }
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn symlink(&self, target: &str, link_path: &str) -> Result<VfsAttr> {
        let rel = normalize_rel_path(link_path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("Cannot create symlink at root or inside .tarfs"));
        }
        validate_rel_path(&rel)?;
        if target.is_empty() {
            return Err(anyhow!("Symlink target cannot be empty"));
        }

        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();

        if let Some(dirty) = guard.wal.dirty.get(&rel) {
            if !matches!(dirty, DirtyEntry::Whiteout { .. }) {
                return Err(anyhow!("EEXIST: File exists '{rel}'"));
            }
        } else if let Some(frozen_dirty) = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&rel))
        {
            if !matches!(frozen_dirty, DirtyEntry::Whiteout { .. }) {
                return Err(anyhow!("EEXIST: File exists '{rel}'"));
            }
        } else if guard.composite.get_entry(&rel)?.is_some() {
            return Err(anyhow!("EEXIST: File exists '{rel}'"));
        }

        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;
        guard.wal.dirty.insert(
            rel.clone(),
            DirtyEntry::Symlink {
                path: rel.clone(),
                target: target.to_string(),
                uid: 501,
                gid: 20,
                mtime_sec: now,
            },
        );
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        self.getattr_unlocked(&guard, &rel)
    }

    pub fn readlink(&self, path: &str) -> Result<String> {
        let rel = normalize_rel_path(path);
        validate_rel_path(&rel)?;
        let guard = self.inner.lock().unwrap();

        let resolved_dirty = guard
            .wal
            .dirty
            .get(&rel)
            .or_else(|| guard.frozen_overlay.as_ref().and_then(|f| f.dirty.get(&rel)));
        if let Some(dirty) = resolved_dirty {
            match dirty {
                DirtyEntry::Whiteout { .. } => return Err(anyhow!("ENOENT: Path '{rel}' is deleted")),
                DirtyEntry::Symlink { target, .. } => return Ok(target.clone()),
                _ => return Err(anyhow!("EINVAL: Path '{rel}' is not a symlink")),
            }
        }

        if let Some(entry) = guard.composite.get_entry(&rel)? {
            if entry.kind == EntryKind::Symlink {
                return entry
                    .symlink_target
                    .ok_or_else(|| anyhow!("Symlink entry '{rel}' missing target"));
            }
            return Err(anyhow!("EINVAL: Path '{rel}' is not a symlink"));
        }

        Err(anyhow!("ENOENT: Path '{rel}' not found"))
    }

    pub fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: Cannot chmod .tarfs virtual namespace"));
        }
        if !rel.is_empty() {
            validate_rel_path(&rel)?;
        }
        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        if let Some(dirty) = guard.wal.dirty.get_mut(&rel) {
            match dirty {
                DirtyEntry::StagedFile {
                    mode: ref mut m,
                    mtime_sec,
                    ..
                } => {
                    *m = mode;
                    *mtime_sec = now;
                }
                DirtyEntry::MetadataOnlyFile { ref mut entry } => {
                    entry.mode = mode;
                    entry.mtime_sec = now;
                }
                DirtyEntry::Directory {
                    mode: ref mut m,
                    mtime_sec,
                    ..
                } => {
                    *m = mode;
                    *mtime_sec = now;
                }
                DirtyEntry::Symlink { .. } => return Ok(()),
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
            }
        } else if let Some(mut lower_entry) = guard.composite.get_entry(&rel)? {
            if lower_entry.kind == EntryKind::Directory {
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::Directory {
                        path: rel.clone(),
                        mode,
                        uid: lower_entry.uid,
                        gid: lower_entry.gid,
                        mtime_sec: now,
                        xattrs: lower_entry.xattrs,
                    },
                );
            } else if lower_entry.kind == EntryKind::Symlink {
                return Ok(());
            } else {
                lower_entry.mode = mode;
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

    pub fn chown(&self, path: &str, uid: u32, gid: u32) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: Cannot chown .tarfs virtual namespace"));
        }
        if !rel.is_empty() {
            validate_rel_path(&rel)?;
        }
        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        if let Some(dirty) = guard.wal.dirty.get_mut(&rel) {
            match dirty {
                DirtyEntry::StagedFile {
                    uid: ref mut u,
                    gid: ref mut g,
                    mtime_sec,
                    ..
                } => {
                    *u = uid;
                    *g = gid;
                    *mtime_sec = now;
                }
                DirtyEntry::MetadataOnlyFile { ref mut entry } => {
                    entry.uid = uid;
                    entry.gid = gid;
                    entry.mtime_sec = now;
                }
                DirtyEntry::Directory {
                    uid: ref mut u,
                    gid: ref mut g,
                    mtime_sec,
                    ..
                } => {
                    *u = uid;
                    *g = gid;
                    *mtime_sec = now;
                }
                DirtyEntry::Symlink {
                    uid: ref mut u,
                    gid: ref mut g,
                    mtime_sec,
                    ..
                } => {
                    *u = uid;
                    *g = gid;
                    *mtime_sec = now;
                }
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
            }
        } else if let Some(mut lower_entry) = guard.composite.get_entry(&rel)? {
            if lower_entry.kind == EntryKind::Directory {
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::Directory {
                        path: rel.clone(),
                        mode: lower_entry.mode,
                        uid,
                        gid,
                        mtime_sec: now,
                        xattrs: lower_entry.xattrs,
                    },
                );
            } else {
                lower_entry.uid = uid;
                lower_entry.gid = gid;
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

    pub fn rename(&self, src_path: &str, dst_path: &str) -> Result<()> {
        let src = normalize_rel_path(src_path);
        let dst = normalize_rel_path(dst_path);
        if src.is_empty() || dst.is_empty() {
            return Err(anyhow!("Cannot rename root path"));
        }
        if src == dst {
            return Ok(());
        }
        if src == ".tarfs"
            || src.starts_with(".tarfs/")
            || dst == ".tarfs"
            || dst.starts_with(".tarfs/")
        {
            return Err(anyhow!("EACCES: Cannot rename .tarfs virtual namespace paths"));
        }
        validate_rel_path(&src)?;
        validate_rel_path(&dst)?;

        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();

        let src_dirty = guard.wal.dirty.get(&src);
        let src_frozen = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&src).cloned());
        let src_existed_in_frozen = src_frozen
            .as_ref()
            .is_some_and(|e| !matches!(e, DirtyEntry::Whiteout { .. }));
        let src_lower = guard.composite.get_entry(&src)?;
        let src_existed_below =
            src_existed_in_frozen || (src_frozen.is_none() && src_lower.is_some());
        let is_src_dir = match src_dirty {
            Some(DirtyEntry::Whiteout { .. }) => return Err(anyhow!("ENOENT: '{src}' is deleted")),
            Some(DirtyEntry::Directory { .. }) => true,
            Some(_) => false,
            None => match &src_frozen {
                Some(DirtyEntry::Whiteout { .. }) => {
                    return Err(anyhow!("ENOENT: '{src}' is deleted"));
                }
                Some(DirtyEntry::Directory { .. }) => true,
                Some(_) => false,
                None => match &src_lower {
                    Some(entry) if entry.kind == EntryKind::Directory => true,
                    Some(_) => false,
                    None => return Err(anyhow!("ENOENT: Source '{src}' not found")),
                },
            },
        };

        let dst_attr = self.getattr_unlocked(&guard, &dst);

        if is_src_dir {
            if dst.starts_with(&format!("{src}/")) {
                return Err(anyhow!("EINVAL: Cannot rename directory into a subdirectory of itself"));
            }
            if let Ok(attr) = dst_attr {
                if attr.kind != EntryKind::Directory {
                    return Err(anyhow!("ENOTDIR: Cannot overwrite non-directory with directory"));
                }
                let mut child_names = BTreeSet::new();
                for entry in guard.composite.list_children(&dst)? {
                    let (_, name) = split_parent_name(&entry.path);
                    child_names.insert(name);
                }
                if let Some(ref frozen) = guard.frozen_overlay {
                    for (frozen_path, frozen_entry) in &frozen.dirty {
                        let (parent, name) = split_parent_name(frozen_path);
                        if parent == dst {
                            if matches!(frozen_entry, DirtyEntry::Whiteout { .. }) {
                                child_names.remove(&name);
                            } else {
                                child_names.insert(name);
                            }
                        }
                    }
                }
                for (dirty_path, dirty_entry) in &guard.wal.dirty {
                    let (parent, name) = split_parent_name(dirty_path);
                    if parent == dst {
                        if matches!(dirty_entry, DirtyEntry::Whiteout { .. }) {
                            child_names.remove(&name);
                        } else {
                            child_names.insert(name);
                        }
                    }
                }
                if !child_names.is_empty() {
                    return Err(anyhow!("ENOTEMPTY: Destination directory is not empty"));
                }
            }
        } else if let Ok(attr) = dst_attr {
            if attr.kind == EntryKind::Directory {
                return Err(anyhow!("EISDIR: Cannot overwrite directory with non-directory"));
            }
        }

        self.ensure_parent_dirs_unlocked(&mut guard, &dst, now)?;

        if is_src_dir {
            let src_prefix = format!("{src}/");
            let dst_prefix = format!("{dst}/");

            // Promote any frozen_overlay descendants under src/ not yet in wal.dirty so they move to dst/
            let frozen_descendants: Vec<String> = guard
                .frozen_overlay
                .as_ref()
                .map(|f| {
                    f.dirty
                        .keys()
                        .filter(|k| k.starts_with(&src_prefix) && !guard.wal.dirty.contains_key(*k))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            for fk in frozen_descendants {
                self.promote_frozen_entry_for_mutation(&mut guard, &fk)?;
            }

            let dirty_keys: Vec<String> = guard
                .wal
                .dirty
                .keys()
                .filter(|k| k.starts_with(&src_prefix))
                .cloned()
                .collect();
            let mut migrated_dirty = Vec::new();
            for k in dirty_keys {
                let dirty = guard.wal.dirty.remove(&k).unwrap();
                let suffix = &k[src_prefix.len()..];
                let new_path = format!("{dst_prefix}{suffix}");
                let moved_entry = match dirty {
                    DirtyEntry::StagedFile {
                        staging_file_name,
                        mode,
                        uid,
                        gid,
                        origin_existed,
                        xattrs,
                        ..
                    } => {
                        let dst_in_lower = guard.composite.get_entry(&new_path)?.is_some();
                        DirtyEntry::StagedFile {
                            path: new_path.clone(),
                            staging_file_name,
                            mode,
                            uid,
                            gid,
                            mtime_sec: now,
                            origin_existed: origin_existed || dst_in_lower,
                            xattrs,
                        }
                    }
                    DirtyEntry::MetadataOnlyFile { mut entry } => {
                        entry.path = new_path.clone();
                        entry.mtime_sec = now;
                        DirtyEntry::MetadataOnlyFile { entry }
                    }
                    DirtyEntry::Directory {
                        mode,
                        uid,
                        gid,
                        xattrs,
                        ..
                    } => DirtyEntry::Directory {
                        path: new_path.clone(),
                        mode,
                        uid,
                        gid,
                        mtime_sec: now,
                        xattrs,
                    },
                    DirtyEntry::Symlink {
                        target, uid, gid, ..
                    } => DirtyEntry::Symlink {
                        path: new_path.clone(),
                        target,
                        uid,
                        gid,
                        mtime_sec: now,
                    },
                    DirtyEntry::Whiteout { .. } => DirtyEntry::Whiteout {
                        path: new_path.clone(),
                        mtime_sec: now,
                    },
                };
                migrated_dirty.push((new_path, moved_entry));
            }
            for (new_path, moved_entry) in migrated_dirty {
                guard.wal.dirty.insert(new_path, moved_entry);
            }

            let lower_descendants = guard.composite.list_descendants(&src)?;
            for lower_entry in lower_descendants {
                let suffix = &lower_entry.path[src_prefix.len()..];
                let new_path = format!("{dst_prefix}{suffix}");
                if !guard.wal.dirty.contains_key(&new_path) {
                    match lower_entry.kind {
                        EntryKind::Directory => {
                            guard.wal.dirty.insert(
                                new_path.clone(),
                                DirtyEntry::Directory {
                                    path: new_path,
                                    mode: lower_entry.mode,
                                    uid: lower_entry.uid,
                                    gid: lower_entry.gid,
                                    mtime_sec: now,
                                    xattrs: lower_entry.xattrs,
                                },
                            );
                        }
                        EntryKind::Symlink => {
                            guard.wal.dirty.insert(
                                new_path.clone(),
                                DirtyEntry::Symlink {
                                    path: new_path,
                                    target: lower_entry.symlink_target.unwrap_or_default(),
                                    uid: lower_entry.uid,
                                    gid: lower_entry.gid,
                                    mtime_sec: now,
                                },
                            );
                        }
                        EntryKind::File => {
                            let mut entry = lower_entry;
                            entry.path = new_path.clone();
                            entry.mtime_sec = now;
                            guard.wal.dirty.insert(
                                new_path,
                                DirtyEntry::MetadataOnlyFile { entry },
                            );
                        }
                        EntryKind::Whiteout => {}
                    }
                }
            }

            let src_dirty_root = match guard.wal.dirty.remove(&src) {
                Some(d) => Some(d),
                None => src_frozen.clone(),
            };
            let moved_root = match src_dirty_root {
                Some(DirtyEntry::Directory {
                    mode,
                    uid,
                    gid,
                    xattrs,
                    ..
                }) => DirtyEntry::Directory {
                    path: dst.clone(),
                    mode,
                    uid,
                    gid,
                    mtime_sec: now,
                    xattrs,
                },
                _ => {
                    let entry = src_lower.as_ref().unwrap();
                    DirtyEntry::Directory {
                        path: dst.clone(),
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime_sec: now,
                        xattrs: entry.xattrs.clone(),
                    }
                }
            };
            guard.wal.dirty.insert(dst, moved_root);

            if src_existed_below {
                guard.wal.dirty.insert(
                    src.clone(),
                    DirtyEntry::Whiteout {
                        path: src,
                        mtime_sec: now,
                    },
                );
            }
        } else {
            self.promote_frozen_entry_for_mutation(&mut guard, &src)?;
            if let Some(dirty) = guard.wal.dirty.remove(&src) {
                let moved = match dirty {
                    DirtyEntry::StagedFile {
                        staging_file_name,
                        mode,
                        uid,
                        gid,
                        xattrs,
                        ..
                    } => {
                        let dst_in_lower = guard.composite.get_entry(&dst)?.is_some();
                        DirtyEntry::StagedFile {
                            path: dst.clone(),
                            staging_file_name,
                            mode,
                            uid,
                            gid,
                            mtime_sec: now,
                            origin_existed: dst_in_lower,
                            xattrs,
                        }
                    }
                    DirtyEntry::MetadataOnlyFile { mut entry } => {
                        entry.path = dst.clone();
                        entry.mtime_sec = now;
                        DirtyEntry::MetadataOnlyFile { entry }
                    }
                    DirtyEntry::Symlink {
                        target,
                        uid,
                        gid,
                        ..
                    } => DirtyEntry::Symlink {
                        path: dst.clone(),
                        target,
                        uid,
                        gid,
                        mtime_sec: now,
                    },
                    DirtyEntry::Directory { .. } => unreachable!(),
                    DirtyEntry::Whiteout { .. } => {
                        return Err(anyhow!("ENOENT: '{src}' is deleted"));
                    }
                };
                guard.wal.dirty.insert(dst, moved);
            } else if let Some(mut lower_entry) = src_lower {
                lower_entry.path = dst.clone();
                lower_entry.mtime_sec = now;
                guard
                    .wal
                    .dirty
                    .insert(dst, DirtyEntry::MetadataOnlyFile { entry: lower_entry });
            }

            if src_existed_below {
                guard.wal.dirty.insert(
                    src.clone(),
                    DirtyEntry::Whiteout {
                        path: src,
                        mtime_sec: now,
                    },
                );
            }
        }

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }
}
